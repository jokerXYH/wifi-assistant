using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace WifiAssistant
{
    internal sealed class WifiHistory
    {
        private const string HistoryPath = @"Software\WifiAssistant\AccessPoints";
        private const string ExclusionsPath = @"Software\WifiAssistant\ExcludedAccessPoints";
        private const string GoodValue = "GoodBssid";
        private const string ExclusionsValue = "Bssids";
        private static readonly TimeSpan BlockDuration = TimeSpan.FromMinutes(5);
        private static readonly Regex BssidPattern = new Regex(@"\A(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\z");
        private static readonly object ExclusionLock = new object();
        private readonly Dictionary<string, NetworkHistory> networks = new Dictionary<string, NetworkHistory>();

        public string[] GetExcluded(string ssid)
        {
            string escaped = EncodeSsid(ssid);
            if (escaped == null) return new string[0];

            string[] addresses = new string[0];
            WithKey(() => Registry.CurrentUser.OpenSubKey(ExclusionsPath + "\\" + escaped),
                key => addresses = ReadExclusions(key));
            return addresses;
        }

        public void SetExcluded(string ssid, string bssid, bool excluded)
        {
            string escaped = EncodeSsid(ssid);
            if (escaped == null) throw new ArgumentException("Wi-Fi 名称无效。", "ssid");
            string address = NormalizeBssid(bssid);
            if (address == null) throw new ArgumentException("热点的 BSSID 格式无效。", "bssid");

            lock (ExclusionLock)
            {
                try
                {
                    using (RegistryKey key = Registry.CurrentUser.CreateSubKey(ExclusionsPath + "\\" + escaped))
                    {
                        if (key == null) throw new IOException("无法打开排除列表的注册表项。");
                        var addresses = new SortedSet<string>(ReadExclusions(key), StringComparer.Ordinal);
                        if (excluded) addresses.Add(address);
                        else addresses.Remove(address);
                        key.SetValue(ExclusionsValue, string.Join(",", addresses), RegistryValueKind.String);
                    }
                }
                catch (Exception error)
                {
                    if (!(error is IOException || error is UnauthorizedAccessException || error is SecurityException)) throw;
                    throw new InvalidOperationException("无法保存已排除的热点。请检查当前 Windows 用户的注册表写入权限后重试。", error);
                }
            }
        }

        public string GetGood(Guid adapter, string ssid)
        {
            NetworkHistory network = GetNetwork(adapter, ssid);
            return network == null ? null : network.GoodBssid;
        }

        public void SetGood(Guid adapter, string ssid, string bssid)
        {
            string address = NormalizeBssid(bssid);
            if (address == null) return;
            NetworkHistory network = GetNetwork(adapter, ssid);
            if (network == null) return;

            network.GoodBssid = address;
            WithKey(() => Registry.CurrentUser.CreateSubKey(network.Path),
                key => key.SetValue(GoodValue, address, RegistryValueKind.String));
        }

        public DateTime GetBlockedUntil(Guid adapter, string ssid, string bssid)
        {
            string address = NormalizeBssid(bssid);
            if (address == null) return DateTime.MinValue;
            NetworkHistory network = GetNetwork(adapter, ssid);
            if (network == null) return DateTime.MinValue;

            DateTime until;
            return network.Blocked.TryGetValue(address, out until) && until > DateTime.UtcNow ? until : DateTime.MinValue;
        }

        public void SetBlocked(Guid adapter, string ssid, string bssid, DateTime untilUtc)
        {
            string address = NormalizeBssid(bssid);
            if (address == null) return;
            NetworkHistory network = GetNetwork(adapter, ssid);
            if (network == null) return;

            DateTime now = DateTime.UtcNow;
            if (untilUtc <= now)
            {
                ClearBlocked(adapter, ssid, address);
                return;
            }

            DateTime latest = now.Add(BlockDuration);
            untilUtc = untilUtc > latest ? latest : DateTime.SpecifyKind(untilUtc, DateTimeKind.Utc);
            foreach (string expired in network.Blocked.Where(item => item.Value <= now).Select(item => item.Key).ToArray())
                network.Blocked.Remove(expired);
            network.Blocked[address] = untilUtc;

            WithKey(() => Registry.CurrentUser.CreateSubKey(network.Path), key =>
            {
                key.SetValue(address, untilUtc.Ticks, RegistryValueKind.QWord);
                foreach (string name in key.GetValueNames())
                {
                    if (NormalizeBssid(name) != null && ReadBlockedUntil(key, name, now) == DateTime.MinValue)
                        key.DeleteValue(name, false);
                }
            });
        }

        public void ClearBlocked(Guid adapter, string ssid, string bssid)
        {
            string address = NormalizeBssid(bssid);
            if (address == null) return;
            NetworkHistory network = GetNetwork(adapter, ssid);
            if (network == null) return;

            network.Blocked.Remove(address);
            WithKey(() => Registry.CurrentUser.OpenSubKey(network.Path, true), key => key.DeleteValue(address, false));
        }

        private NetworkHistory GetNetwork(Guid adapter, string ssid)
        {
            if (adapter == Guid.Empty) return null;
            string escaped = EncodeSsid(ssid);
            if (escaped == null) return null;
            string path = HistoryPath + "\\" + adapter.ToString("N") + "\\" + escaped;

            NetworkHistory network;
            if (networks.TryGetValue(path, out network)) return network;

            network = new NetworkHistory(path);
            networks[path] = network;
            WithKey(() => Registry.CurrentUser.OpenSubKey(path), key =>
            {
                network.GoodBssid = NormalizeBssid(key.GetValue(GoodValue, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string);
                DateTime now = DateTime.UtcNow;
                foreach (string name in key.GetValueNames())
                {
                    string address = NormalizeBssid(name);
                    if (address == null) continue;
                    DateTime until = ReadBlockedUntil(key, name, now);
                    if (until > now) network.Blocked[address] = until;
                }
            });
            return network;
        }

        private static string EncodeSsid(string ssid)
        {
            if (string.IsNullOrEmpty(ssid) || ssid.Length > 32) return null;

            var escaped = new StringBuilder(ssid.Length * 4);
            foreach (char character in ssid)
                escaped.Append(((int)character).ToString("X4", CultureInfo.InvariantCulture));
            return escaped.ToString();
        }

        private static string[] ReadExclusions(RegistryKey key)
        {
            object storedValue = key.GetValue(ExclusionsValue, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (storedValue == null) return new string[0];

            return (storedValue as string ?? "").Split(',').Select(NormalizeBssid)
                .Where(address => address != null).Distinct(StringComparer.Ordinal).ToArray();
        }

        private static string NormalizeBssid(string bssid)
        {
            return bssid != null && BssidPattern.IsMatch(bssid) ? bssid.ToUpperInvariant() : null;
        }

        private static DateTime ReadBlockedUntil(RegistryKey key, string name, DateTime now)
        {
            object value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (!(value is long)) return DateTime.MinValue;

            long ticks = (long)value;
            return ticks > now.Ticks && ticks <= now.Add(BlockDuration).Ticks
                ? new DateTime(ticks, DateTimeKind.Utc)
                : DateTime.MinValue;
        }

        private static void WithKey(Func<RegistryKey> open, Action<RegistryKey> action)
        {
            try
            {
                using (RegistryKey key = open())
                {
                    if (key != null) action(key);
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (SecurityException) { }
        }

        private sealed class NetworkHistory
        {
            public readonly string Path;
            public readonly Dictionary<string, DateTime> Blocked = new Dictionary<string, DateTime>();
            public string GoodBssid;

            public NetworkHistory(string path)
            {
                Path = path;
            }
        }
    }
}
