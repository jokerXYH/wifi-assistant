using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Xml;
using Microsoft.Win32.SafeHandles;

namespace WifiAssistant
{
    internal sealed class WifiAdapter
    {
        public Guid Id;
        public string Name;

        public override string ToString()
        {
            return Name;
        }
    }

    internal sealed class AccessPoint
    {
        public string Ssid;
        public string Bssid;
        public byte[] Mac;
        public int Signal;
        public int Rssi;
        public int Frequency;
        public int Phy;
        public string Band;
        public string Standard;
        public bool Secured;
        public bool CanCreateProfile;
        public bool SupportsWpa3;
        internal bool SupportsWpa2;
        internal byte[] SsidBytes;
    }

    internal sealed class WifiConnection
    {
        public string Ssid;
        public string Bssid;
        public string Profile;
        public byte[] Mac;
        public int Signal;
        public uint RxRate;
        public uint TxRate;
    }

    internal sealed class WifiNative : IDisposable
    {
        private const uint SourceAcm = 8;
        private const uint ScanComplete = 7;
        private const uint ScanFail = 8;
        private const int Infrastructure = 1;
        private const int InterfaceConnected = 1;
        private const int CurrentConnection = 7;
        private const int SupportedInfrastructureAuthCipherPairs = 9;
        private const uint AccessDenied = 5;
        private const uint AlreadyExists = 183;
        private const uint NotFound = 1168;
        private const uint InvalidState = 5023;
        internal const uint RadioPoweredDown = 0x80342002;
        private const string ProfileNamespace = "http://www.microsoft.com/networking/WLAN/profile/v1";
        private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);

        private readonly WlanHandle handle;
        private readonly object scanLock = new object();
        private readonly HashSet<Tuple<Guid, string>> created = new HashSet<Tuple<Guid, string>>();

        public WifiNative()
        {
            uint version;
            Check(WlanOpenHandle(2, IntPtr.Zero, out version, out handle), "打开 Windows 无线服务");
        }

        public WifiAdapter[] GetAdapters()
        {
            IntPtr list;
            Check(WlanEnumInterfaces(handle, IntPtr.Zero, out list), "枚举 Wi-Fi 网卡");
            try
            {
                List<WifiAdapter> result = new List<WifiAdapter>();
                int count = Marshal.ReadInt32(list);
                int size = Marshal.SizeOf(typeof(InterfaceInfo));
                for (int i = 0; i < count; i++)
                {
                    InterfaceInfo info = Read<InterfaceInfo>(IntPtr.Add(list, 8 + i * size));
                    result.Add(new WifiAdapter { Id = info.Id, Name = info.Description });
                }
                return result.ToArray();
            }
            finally { WlanFreeMemory(list); }
        }

        public AccessPoint[] Scan(Guid adapter, string ssid, CancellationToken token)
        {
            lock (scanLock)
            {
                token.ThrowIfCancellationRequested();
                using (ManualResetEvent done = new ManualResetEvent(false))
                {
                    uint scanReason = 0;
                    bool failed = false;
                    WlanCallback callback = delegate(ref Notification data, IntPtr context)
                    {
                        if (data.Source != SourceAcm || data.Interface != adapter)
                            return;
                        if (data.Code == ScanComplete || data.Code == ScanFail)
                        {
                            failed = data.Code == ScanFail;
                            scanReason = failed && data.Size >= 4 && data.Data != IntPtr.Zero
                                ? unchecked((uint)Marshal.ReadInt32(data.Data)) : 0;
                            done.Set();
                        }
                    };
                    uint previous;
                    Check(WlanRegisterNotification(handle, SourceAcm, false, callback, IntPtr.Zero,
                        IntPtr.Zero, out previous), "订阅 Wi-Fi 扫描结果");
                    try
                    {
                        Guid scanAdapter = adapter;
                        Check(WlanScan(handle, ref scanAdapter, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero),
                            "扫描 Wi-Fi", true);
                        int completed = WaitHandle.WaitAny(new[] { done, token.WaitHandle }, 4000);
                        token.ThrowIfCancellationRequested();
                        if (completed == 0 && failed)
                            throw new InvalidOperationException("扫描 Wi-Fi 失败。" + Reason(scanReason));
                    }
                    finally
                    {
                        WlanRegisterNotification(handle, 0, false, null, IntPtr.Zero, IntPtr.Zero, out previous);
                        GC.KeepAlive(callback);
                    }
                }
                return GetCachedAccessPoints(adapter, ssid);
            }
        }

        public AccessPoint[] GetCachedAccessPoints(Guid adapter, string ssid)
        {
            IntPtr list;
            Check(WlanGetNetworkBssList(handle, ref adapter, IntPtr.Zero, 3, false,
                IntPtr.Zero, out list), "读取 Wi-Fi 热点", true);
            try
            {
                int length = Marshal.ReadInt32(list);
                int entries = Marshal.ReadInt32(list, 4);
                int size = Marshal.SizeOf(typeof(BssEntry));
                if (length < 8 || entries < 0 || entries > (length - 8) / size)
                    throw new InvalidOperationException("Windows 返回的 Wi-Fi 热点列表不完整。");

                Dictionary<string, AccessPoint> result = new Dictionary<string, AccessPoint>();
                for (int i = 0; i < entries; i++)
                {
                    int offset = 8 + i * size;
                    IntPtr pointer = IntPtr.Add(list, offset);
                    BssEntry entry = Read<BssEntry>(pointer);
                    if (entry.Type != Infrastructure)
                        continue;
                    string name = Decode(entry.Ssid);
                    if (string.IsNullOrEmpty(name) || (ssid != null && !string.Equals(name, ssid, StringComparison.Ordinal)))
                        continue;

                    AccessPoint ap = new AccessPoint
                    {
                        Ssid = name,
                        Bssid = FormatMac(entry.Mac),
                        Mac = entry.Mac,
                        Signal = (int)Math.Min(100u, entry.Signal),
                        Rssi = entry.Rssi,
                        Frequency = entry.Frequency,
                        Phy = entry.Phy,
                        Band = GetBand(entry.Frequency),
                        Standard = GetStandard(entry.Phy, entry.Frequency),
                        Secured = (entry.Capabilities & 0x10) != 0,
                        SsidBytes = entry.Ssid.Bytes.Take((int)entry.Ssid.Length).ToArray()
                    };

                    if (entry.IeOffset >= size && entry.IeSize > 0 &&
                        entry.IeOffset <= length - offset && entry.IeSize <= length - offset - entry.IeOffset)
                    {
                        byte[] elements = new byte[entry.IeSize];
                        Marshal.Copy(IntPtr.Add(pointer, entry.IeOffset), elements, 0, elements.Length);
                        ReadSecurity(ap, elements);
                    }
                    ap.CanCreateProfile = !ap.Secured || ap.SupportsWpa2 || ap.SupportsWpa3;

                    AccessPoint existing;
                    string key = ssid == null ? name + "\0" + ap.Bssid : ap.Bssid;
                    if (!result.TryGetValue(key, out existing) || ap.Signal > existing.Signal)
                        result[key] = ap;
                }
                return result.Values.ToArray();
            }
            finally { WlanFreeMemory(list); }
        }

        public WifiConnection GetCurrent(Guid adapter)
        {
            IntPtr pointer;
            uint size;
            uint error = WlanQueryInterface(handle, ref adapter, CurrentConnection, IntPtr.Zero, out size,
                out pointer, IntPtr.Zero);
            if (error == InvalidState || error == RadioPoweredDown)
                return null;
            Check(error, "读取当前 Wi-Fi 连接", true);
            try
            {
                if (size < Marshal.SizeOf(typeof(ConnectionAttributes)))
                    throw new InvalidOperationException("Windows 返回的 Wi-Fi 连接信息不完整。");
                ConnectionAttributes state = Read<ConnectionAttributes>(pointer);
                if (state.State != InterfaceConnected)
                    return null;
                return new WifiConnection
                {
                    Ssid = Decode(state.Association.Ssid),
                    Bssid = FormatMac(state.Association.Mac),
                    Mac = state.Association.Mac,
                    Profile = state.Profile,
                    Signal = (int)Math.Min(100u, state.Association.Quality),
                    RxRate = state.Association.RxRate,
                    TxRate = state.Association.TxRate
                };
            }
            finally { WlanFreeMemory(pointer); }
        }

        public string FindProfile(Guid adapter, string ssid)
        {
            IntPtr list;
            Check(WlanGetProfileList(handle, ref adapter, IntPtr.Zero, out list), "读取已保存的 Wi-Fi 配置");
            try
            {
                int count = Marshal.ReadInt32(list);
                int size = Marshal.SizeOf(typeof(ProfileInfo));
                for (int i = 0; i < count; i++)
                {
                    ProfileInfo entry = Read<ProfileInfo>(IntPtr.Add(list, 8 + i * size));
                    IntPtr xml;
                    uint flags = 0;
                    uint error = WlanGetProfile(handle, ref adapter, entry.Name, IntPtr.Zero, out xml,
                        ref flags, IntPtr.Zero);
                    if (error == NotFound || error == AccessDenied && entry.Name != ssid)
                        continue;
                    Check(error, "读取 Wi-Fi 配置");
                    try
                    {
                        if (MatchesSsid(Marshal.PtrToStringUni(xml), ssid))
                            return entry.Name;
                    }
                    finally { WlanFreeMemory(xml); }
                }
                return null;
            }
            finally { WlanFreeMemory(list); }
        }

        public string CreateProfile(Guid adapter, string ssid, string password, AccessPoint ap)
        {
            if (!ap.CanCreateProfile)
                throw new InvalidOperationException("请先在 Windows Wi-Fi 设置中连接此网络并保存配置。");
            if (!ap.Secured && !string.IsNullOrEmpty(password))
                throw new InvalidOperationException("此热点是开放网络。请核对 SSID 与安全类型。");

            string authentication = "open";
            string encryption = "none";
            string keyType = "passPhrase";
            if (ap.Secured)
            {
                if (ap.SupportsWpa3 && SupportsSae(adapter))
                    authentication = "WPA3SAE";
                else if (ap.SupportsWpa2)
                    authentication = "WPA2PSK";
                else
                    throw new InvalidOperationException("此网卡未报告支持 WPA3-Personal。请先通过 Windows Wi-Fi 设置保存配置。");

                encryption = "AES";
                bool hexKey = authentication == "WPA2PSK" && password != null && password.Length == 64
                    && password.All(Uri.IsHexDigit);
                if (!hexKey && (password == null || password.Length < 8 || password.Length > 63
                    || password.Any(character => character < ' ' || character > '~')))
                    throw new ArgumentException("请输入 8 至 63 位 ASCII Wi-Fi 密码。WPA2 也接受 64 位十六进制密钥。");
                if (hexKey)
                    keyType = "networkKey";
            }

            string name = ssid;
            uint reason;
            uint error = SetProfile(adapter, name, ssid, ap.SsidBytes, authentication, encryption, keyType, password, out reason);
            if (error == AlreadyExists)
            {
                name = ssid + "（Wi-Fi 助手 " + Guid.NewGuid().ToString("N").Substring(0, 8) + "）";
                error = SetProfile(adapter, name, ssid, ap.SsidBytes, authentication, encryption, keyType, password, out reason);
            }
            Check(error, "保存当前用户的 Wi-Fi 配置。" + Reason(reason));
            lock (created) { created.Add(Tuple.Create(adapter, name)); }
            return name;
        }

        private uint SetProfile(Guid adapter, string name, string ssid, byte[] ssidBytes, string authentication,
            string encryption, string keyType, string password, out uint reason)
        {
            StringBuilder xml = new StringBuilder();
            using (XmlWriter writer = XmlWriter.Create(xml, new XmlWriterSettings { OmitXmlDeclaration = true }))
            {
                writer.WriteStartElement("WLANProfile", ProfileNamespace);
                writer.WriteElementString("name", name);
                writer.WriteStartElement("SSIDConfig");
                writer.WriteStartElement("SSID");
                writer.WriteElementString("hex", BitConverter.ToString(ssidBytes).Replace("-", ""));
                writer.WriteElementString("name", ssid);
                writer.WriteEndElement();
                writer.WriteEndElement();
                writer.WriteElementString("connectionType", "ESS");
                writer.WriteElementString("connectionMode", "manual");
                writer.WriteStartElement("MSM");
                writer.WriteStartElement("security");
                writer.WriteStartElement("authEncryption");
                writer.WriteElementString("authentication", authentication);
                writer.WriteElementString("encryption", encryption);
                writer.WriteElementString("useOneX", "false");
                writer.WriteEndElement();
                if (authentication != "open")
                {
                    writer.WriteStartElement("sharedKey");
                    writer.WriteElementString("keyType", keyType);
                    writer.WriteElementString("protected", "false");
                    writer.WriteElementString("keyMaterial", password);
                    writer.WriteEndElement();
                }
            }
            return WlanSetProfile(handle, ref adapter, 2, xml.ToString(), null, false, IntPtr.Zero, out reason);
        }

        public void DiscardCreatedProfile(Guid adapter, string profile)
        {
            lock (created)
            {
                Tuple<Guid, string> key = Tuple.Create(adapter, profile);
                if (!created.Contains(key))
                    return;
                uint error = WlanDeleteProfile(handle, ref adapter, profile, IntPtr.Zero);
                if (error != NotFound)
                    Check(error, "移除本次新建的 Wi-Fi 配置");
                created.Remove(key);
            }
        }

        public void Connect(Guid adapter, string profile, byte[] bssid)
        {
            IntPtr wanted = IntPtr.Zero;
            try
            {
                if (bssid != null)
                {
                    if (bssid.Length != 6)
                        throw new ArgumentException("BSSID 必须为 6 字节。", "bssid");

                    int size = Marshal.SizeOf(typeof(BssidList));
                    wanted = Marshal.AllocHGlobal(size);
                    BssidList target = new BssidList
                    {
                        ObjectType = 0x80,
                        Revision = 1,
                        Size = (ushort)size,
                        Count = 1,
                        Total = 1,
                        Mac = bssid
                    };
                    Marshal.StructureToPtr(target, wanted, false);
                }
                ConnectionParameters args = new ConnectionParameters
                {
                    Profile = profile,
                    DesiredBssids = wanted,
                    Type = Infrastructure
                };
                Check(WlanConnect(handle, ref adapter, ref args, IntPtr.Zero), "发起 Wi-Fi 定向连接", true);
            }
            finally
            {
                if (wanted != IntPtr.Zero)
                    Marshal.FreeHGlobal(wanted);
            }
        }

        public void Disconnect(Guid adapter)
        {
            uint error = WlanDisconnect(handle, ref adapter, IntPtr.Zero);
            if (error != InvalidState)
                Check(error, "断开当前 Wi-Fi");
        }

        public void Dispose()
        {
            lock (scanLock) { handle.Dispose(); }
        }

        private bool SupportsSae(Guid adapter)
        {
            IntPtr data;
            uint size;
            uint error = WlanQueryInterface(handle, ref adapter, SupportedInfrastructureAuthCipherPairs,
                IntPtr.Zero, out size, out data, IntPtr.Zero);
            if (error != 0)
                return false;
            try
            {
                if (size < 4)
                    return false;
                int count = Marshal.ReadInt32(data);
                for (int i = 0; i < count && i < (size - 4) / 8; i++)
                {
                    int offset = 4 + i * 8;
                    if (Marshal.ReadInt32(data, offset) == 9 && Marshal.ReadInt32(data, offset + 4) == 4)
                        return true;
                }
                return false;
            }
            finally { WlanFreeMemory(data); }
        }

        private static bool MatchesSsid(string xml, string ssid)
        {
            XmlDocument document = new XmlDocument { XmlResolver = null };
            document.LoadXml(xml);
            XmlNodeList entries = document.SelectNodes(
                "/*[local-name()='WLANProfile']/*[local-name()='SSIDConfig']/*[local-name()='SSID']");
            foreach (XmlNode entry in entries)
            {
                XmlNode hex = entry.SelectSingleNode("*[local-name()='hex']");
                if (hex != null)
                {
                    string value = hex.InnerText.Trim();
                    if (value.Length == 0 || value.Length > 64 || value.Length % 2 != 0 || !value.All(Uri.IsHexDigit))
                        continue;
                    byte[] bytes = new byte[value.Length / 2];
                    for (int i = 0; i < bytes.Length; i++)
                        bytes[i] = byte.Parse(value.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    if (string.Equals(Decode(bytes, bytes.Length), ssid, StringComparison.Ordinal))
                        return true;
                }
                else
                {
                    XmlNode name = entry.SelectSingleNode("*[local-name()='name']");
                    if (name != null && string.Equals(name.InnerText, ssid, StringComparison.Ordinal))
                        return true;
                }
            }
            return false;
        }

        private static void ReadSecurity(AccessPoint ap, byte[] elements)
        {
            for (int i = 0; i + 2 <= elements.Length;)
            {
                int id = elements[i++];
                int bytes = elements[i++];
                if (bytes > elements.Length - i)
                    return;
                if (id == 48)
                {
                    ap.Secured = true;
                    ReadRsn(ap, elements, i, i + bytes);
                }
                else if (id == 221 && bytes >= 4 && elements[i] == 0 && elements[i + 1] == 0x50
                    && elements[i + 2] == 0xf2 && elements[i + 3] == 1)
                {
                    ap.Secured = true;
                }
                i += bytes;
            }
        }

        private static void ReadRsn(AccessPoint ap, byte[] data, int start, int end)
        {
            if (end - start < 10 || data[start] != 1 || data[start + 1] != 0)
                return;
            int index = start + 6;
            int pairCount = data[index] | (data[index + 1] << 8);
            index += 2;
            if (pairCount > (end - index - 2) / 4)
                return;

            bool ccmp = false;
            for (int i = 0; i < pairCount; i++, index += 4)
                ccmp |= RsnOui(data, index) && data[index + 3] == 4;
            if (!ccmp || end - index < 2)
                return;

            int akmCount = data[index] | (data[index + 1] << 8);
            index += 2;
            if (akmCount > (end - index) / 4)
                return;
            for (int i = 0; i < akmCount; i++, index += 4)
            {
                if (!RsnOui(data, index))
                    continue;
                int suite = data[index + 3];
                ap.SupportsWpa2 |= suite == 2 || suite == 4 || suite == 6;
                ap.SupportsWpa3 |= suite == 8 || suite == 9;
            }
        }

        private static bool RsnOui(byte[] data, int index)
        {
            return data[index] == 0 && data[index + 1] == 0x0f && data[index + 2] == 0xac;
        }

        private static string GetBand(int frequency)
        {
            if (frequency >= 2400000 && frequency <= 2500000) return "2.4 GHz";
            if (frequency >= 4900000 && frequency < 5925000) return "5 GHz";
            if (frequency >= 5925000 && frequency <= 7125000) return "6 GHz";
            if (frequency >= 57000000 && frequency <= 71000000) return "60 GHz";
            return frequency > 0 ? (frequency / 1000d).ToString("0.###", CultureInfo.InvariantCulture) + " MHz" : "未知";
        }

        private static string GetStandard(int phy, int frequency)
        {
            switch (phy)
            {
                case 11: return "Wi-Fi 7 / 802.11be";
                case 10: return frequency >= 5925000 && frequency <= 7125000
                    ? "Wi-Fi 6E / 802.11ax" : "Wi-Fi 6 / 802.11ax";
                case 9: return "802.11ad";
                case 8: return "Wi-Fi 5 / 802.11ac";
                case 7: return "Wi-Fi 4 / 802.11n";
                case 6: return "802.11g";
                case 5: return "802.11b";
                case 4: return "802.11a";
                default: return "未知";
            }
        }

        private static string FormatMac(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace('-', ':');
        }

        private static string Decode(Dot11Ssid value)
        {
            return value.Length <= 32 ? Decode(value.Bytes, (int)value.Length) : null;
        }

        private static string Decode(byte[] bytes, int length)
        {
            try { return StrictUtf8.GetString(bytes, 0, length); }
            catch (DecoderFallbackException) { return Encoding.Default.GetString(bytes, 0, length); }
        }

        private static T Read<T>(IntPtr pointer)
        {
            return (T)Marshal.PtrToStructure(pointer, typeof(T));
        }

        private static string Reason(uint reason)
        {
            if (reason == 0)
                return "";
            StringBuilder detail = new StringBuilder(512);
            return WlanReasonCodeToString(reason, (uint)detail.Capacity, detail, IntPtr.Zero) == 0
                ? detail.ToString().Trim() : "WLAN 原因码 0x" + reason.ToString("X");
        }

        private static void Check(uint error, string operation, bool locationRequired = false)
        {
            if (error == 0)
                return;
            if (error == AccessDenied && locationRequired)
                throw new Win32Exception((int)error, operation + "被 Windows 拒绝（错误 5）。请从「高级设置」打开「Windows 位置设置」，开启位置服务并允许桌面应用访问位置后重试。");
            if (error == RadioPoweredDown)
                throw new Win32Exception(unchecked((int)error), operation + "失败：无线网卡暂不可用。请确认飞行模式已关闭、Wi-Fi 已开启后重试。");
            if (error == 1062)
                throw new Win32Exception((int)error, operation + "失败：请启动 Windows 的 WLAN AutoConfig 服务。");
            string message = new Win32Exception((int)error).Message;
            throw new Win32Exception((int)error, operation + "失败（" + error + "）。" + message);
        }

        private sealed class WlanHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            private WlanHandle() : base(true) { }
            protected override bool ReleaseHandle() { return WlanCloseHandle(handle, IntPtr.Zero) == 0; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Dot11Ssid
        {
            public uint Length;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] Bytes;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct InterfaceInfo
        {
            public Guid Id;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Description;
            public int State;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BssEntry
        {
            public Dot11Ssid Ssid;
            public uint PhyId;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public byte[] Mac;
            public int Type;
            public int Phy;
            public int Rssi;
            public uint Signal;
            public byte InRegDomain;
            public ushort BeaconPeriod;
            public ulong Timestamp;
            public ulong HostTimestamp;
            public ushort Capabilities;
            public int Frequency;
            public uint RateLength;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 126)] public ushort[] RateSet;
            public int IeOffset;
            public int IeSize;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct AssociationAttributes
        {
            public Dot11Ssid Ssid;
            public int Type;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public byte[] Mac;
            public int Phy;
            public uint PhyIndex;
            public uint Quality;
            public uint RxRate;
            public uint TxRate;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ConnectionAttributes
        {
            public int State;
            public int Mode;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Profile;
            public AssociationAttributes Association;
            public int SecurityEnabled;
            public int OneXEnabled;
            public int Authentication;
            public int Cipher;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ProfileInfo
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Name;
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ConnectionParameters
        {
            public int Mode;
            public string Profile;
            public IntPtr Ssid;
            public IntPtr DesiredBssids;
            public int Type;
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BssidList
        {
            public byte ObjectType;
            public byte Revision;
            public ushort Size;
            public uint Count;
            public uint Total;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public byte[] Mac;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Notification
        {
            public uint Source;
            public uint Code;
            public Guid Interface;
            public uint Size;
            public IntPtr Data;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void WlanCallback(ref Notification data, IntPtr context);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanOpenHandle(uint version, IntPtr reserved, out uint negotiated, out WlanHandle client);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanCloseHandle(IntPtr client, IntPtr reserved);
        [DllImport("wlanapi.dll")]
        private static extern void WlanFreeMemory(IntPtr memory);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanEnumInterfaces(WlanHandle client, IntPtr reserved, out IntPtr list);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanRegisterNotification(WlanHandle client, uint source, bool ignoreDuplicate,
            WlanCallback callback, IntPtr context, IntPtr reserved, out uint previous);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanScan(WlanHandle client, ref Guid adapter, IntPtr ssid, IntPtr information, IntPtr reserved);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanGetNetworkBssList(WlanHandle client, ref Guid adapter, IntPtr ssid,
            int bssType, bool secured, IntPtr reserved, out IntPtr list);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanQueryInterface(WlanHandle client, ref Guid adapter, int opcode,
            IntPtr reserved, out uint size, out IntPtr data, IntPtr valueType);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanGetProfileList(WlanHandle client, ref Guid adapter, IntPtr reserved, out IntPtr list);
        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
        private static extern uint WlanGetProfile(WlanHandle client, ref Guid adapter, string name, IntPtr reserved,
            out IntPtr xml, ref uint flags, IntPtr grantedAccess);
        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
        private static extern uint WlanSetProfile(WlanHandle client, ref Guid adapter, uint flags, string xml,
            string security, bool overwrite, IntPtr reserved, out uint reason);
        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
        private static extern uint WlanDeleteProfile(WlanHandle client, ref Guid adapter, string name, IntPtr reserved);
        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
        private static extern uint WlanConnect(WlanHandle client, ref Guid adapter, ref ConnectionParameters parameters, IntPtr reserved);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanDisconnect(WlanHandle client, ref Guid adapter, IntPtr reserved);
        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
        private static extern uint WlanReasonCodeToString(uint reason, uint capacity, StringBuilder text, IntPtr reserved);
    }
}
