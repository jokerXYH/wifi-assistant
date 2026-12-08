using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAssistant
{
    internal sealed class WifiUpdate
    {
        public string Message;
        public string Bssid;
        public string Verdict;
        public AccessPoint[] Points;
        public bool Cleanup;
        public bool HasCurrentConnection;
        public WifiConnection CurrentConnection;
        public LinkHealth Gateway;
        public LinkHealth PublicAccess;
    }

    internal sealed class VerifiedConnection
    {
        public Guid Adapter;
        public string Bssid;
        public string Ssid;
        public string Detail;
        public bool Healthy;
        public LinkHealth Gateway;
        public string Profile;
    }

    internal sealed class WifiController : IDisposable
    {
        private readonly WifiHistory history = new WifiHistory();
        private readonly Dictionary<Tuple<Guid, string, string>, DateTime> blacklist =
            new Dictionary<Tuple<Guid, string, string>, DateTime>();
        private WifiNative native;

        private WifiNative Native
        {
            get { return native ?? (native = new WifiNative()); }
        }

        public WifiAdapter[] GetAdapters()
        {
            return Native.GetAdapters();
        }

        public WifiConnection GetCurrentConnection(Guid adapter)
        {
            return Native.GetCurrent(adapter);
        }

        public string ObserveConnection(Guid adapter, TimeSpan duration, IProgress<int> progress, CancellationToken token)
        {
            var samples = new StringBuilder();
            var timer = Stopwatch.StartNew();
            WifiConnection previous = null;
            int count = 0;
            int disconnected = 0;
            int changed = 0;
            int noRoute = 0;
            int noHttps = 0;
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                deadline.CancelAfter(duration);
                try
                {
                    while (!deadline.IsCancellationRequested)
                    {
                        int elapsed = (int)timer.Elapsed.TotalSeconds;
                        if (progress != null) progress.Report(elapsed);
                        WifiConnection current = GetCurrentConnection(adapter);
                        string detail;
                        if (current == null)
                        {
                            disconnected++;
                            detail = "未关联";
                        }
                        else
                        {
                            bool switched = previous != null && !Matches(current, previous.Ssid, previous.Bssid);
                            var link = Task.Run(() => WifiHealth.Check(adapter, deadline.Token), deadline.Token);
                            var internet = Task.Run(() => WifiHealth.CheckInternet(adapter, deadline.Token), deadline.Token);
                            Task.WhenAll(link, internet).GetAwaiter().GetResult();
                            if (switched) changed++;
                            if (!link.Result.Healthy && link.Result.Conclusive) noRoute++;
                            if (!internet.Result.Healthy) noHttps++;
                            detail = (switched ? "连接已切换 · " : "") +
                                (link.Result.Healthy ? (link.Result.LatencyMs.HasValue ? "网关有应答" : "网关未回复 Ping") :
                                    link.Result.Conclusive ? "地址或网关缺失" : "地址或网关未确认") +
                                " · " + internet.Result.Detail;
                        }
                        count++;
                        samples.AppendLine(String.Format("{0,2} 秒  {1}", elapsed, detail));
                        previous = current;
                        var interval = TimeSpan.FromSeconds(elapsed + 5) - timer.Elapsed;
                        if (interval > TimeSpan.Zero) deadline.Token.WaitHandle.WaitOne(interval);
                    }
                }
                catch (OperationCanceledException)
                {
                    token.ThrowIfCancellationRequested();
                }
            }
            token.ThrowIfCancellationRequested();
            return String.Format("共 {0} 次采样 · 未关联 {1} 次 · 连接切换 {2} 次\r\n地址或网关缺失 {3} 次 · HTTPS 未验证 {4} 次\r\n\r\n",
                count, disconnected, changed, noRoute, noHttps) + samples.ToString().TrimEnd();
        }

        public string[] GetExcludedAccessPoints(string ssid)
        {
            return history.GetExcluded(ssid);
        }

        public void SetAccessPointExcluded(string ssid, string bssid, bool excluded)
        {
            history.SetExcluded(ssid, bssid, excluded);
        }

        private HashSet<string> ExcludedAccessPoints(string ssid)
        {
            return new HashSet<string>(GetExcludedAccessPoints(ssid), StringComparer.OrdinalIgnoreCase);
        }

        public AccessPoint[] Scan(Guid adapter, string ssid, CancellationToken token)
        {
            return Rank(Native.Scan(adapter, ssid, token), history.GetGood(adapter, ssid));
        }

        public string[] NearbyNetworks(Guid adapter, bool refresh, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var points = refresh ? Native.Scan(adapter, null, token) : Native.GetCachedAccessPoints(adapter, null);
            return points.OrderByDescending(ap => ap.Signal).Select(ap => ap.Ssid)
                .Distinct(StringComparer.Ordinal).ToArray();
        }

        public VerifiedConnection SmartConnect(Guid adapter, bool checkInternet, IProgress<WifiUpdate> progress,
                                               CancellationToken token)
        {
            var current = Native.GetCurrent(adapter);
            var kept = KeepCurrent(adapter, current, checkInternet, progress, token);
            if (kept != null) return kept;

            var points = Native.Scan(adapter, null, token);
            var choices = points.GroupBy(ap => ap.Ssid, StringComparer.Ordinal)
                .Select(group =>
                {
                    string good = history.GetGood(adapter, group.Key);
                    var excluded = ExcludedAccessPoints(group.Key);
                    return group.Where(ap => ap.Secured && !excluded.Contains(ap.Bssid) &&
                        !IsBlocked(adapter, group.Key, ap.Bssid))
                        .OrderByDescending(ap => ap.Bssid == good && ap.Signal >= 45)
                        .ThenByDescending(ap => ap.Signal >= 65 && ap.Frequency >= 5000000)
                        .ThenByDescending(ap => ap.Signal).FirstOrDefault();
                })
                .Where(ap => ap != null)
                .OrderByDescending(ap => ap.Ssid == (current == null ? null : current.Ssid))
                .ThenByDescending(ap => ap.Bssid == history.GetGood(adapter, ap.Ssid) && ap.Signal >= 45)
                .ThenByDescending(ap => ap.Signal >= 65 && ap.Frequency >= 5000000)
                .ThenByDescending(ap => ap.Signal);

            foreach (var point in choices)
            {
                token.ThrowIfCancellationRequested();
                if (string.IsNullOrEmpty(Native.FindProfile(adapter, point.Ssid))) continue;
                var observed = Native.GetCurrent(adapter);
                if (observed != null && (current == null || !Matches(observed, current.Ssid, current.Bssid)))
                {
                    kept = KeepCurrent(adapter, observed, checkInternet, progress, token);
                    if (kept != null) return kept;
                    current = observed;
                }

                Report(progress, "正在检查已保存的「" + point.Ssid + "」…");
                bool protectOtherNetwork = current == null || current.Ssid == point.Ssid;
                try { return Connect(adapter, point.Ssid, "", null, checkInternet, progress, token, protectOtherNetwork, true); }
                catch (InvalidOperationException ex) { Report(progress, "「" + point.Ssid + "」：" + ex.Message); }
            }
            throw new InvalidOperationException("附近已保存的 Wi-Fi 均未通过连接检查。可在 Windows 中保存其他 Wi-Fi 后重试。");
        }

        private VerifiedConnection KeepCurrent(Guid adapter, WifiConnection current, bool checkInternet,
                                               IProgress<WifiUpdate> progress, CancellationToken token)
        {
            if (current == null) return null;
            var health = WifiHealth.Check(adapter, token);
            if (!health.Healthy)
            {
                Pause(token, 650);
                health = WifiHealth.Check(adapter, token);
            }
            if (!health.Conclusive || !Matches(Native.GetCurrent(adapter), current.Ssid, current.Bssid))
                throw new InvalidOperationException("当前连接正在变化或暂无法判定。已保留连接，请稍后重试。");
            if (!health.Healthy) return null;

            var result = new VerifiedConnection
            {
                Adapter = adapter, Ssid = current.Ssid, Bssid = current.Bssid, Profile = current.Profile,
                Healthy = true, Gateway = health, Detail = "已保留当前连接。" + health.Detail
            };
            if (Complete(result, checkInternet, progress, token)) return result;
            throw new InvalidOperationException("Windows 已切换热点，请稍后重试。");
        }

        public bool CanAutoConnect(Guid adapter, string ssid)
        {
            foreach (var radio in GetAdapters())
            {
                var current = Native.GetCurrent(radio.Id);
                if (current != null && (radio.Id != adapter || current.Ssid != ssid))
                    return false;
            }
            return true;
        }

        public VerifiedConnection Connect(Guid adapter, string ssid, string password, AccessPoint selected,
                                          bool checkInternet, IProgress<WifiUpdate> progress, CancellationToken token,
                                          bool protectOtherNetwork = false, bool savedOnly = false)
        {
            if (protectOtherNetwork && !CanAutoConnect(adapter, ssid))
                throw new InvalidOperationException("当前已连接其他 Wi-Fi，保留现有连接。");

            var excluded = ExcludedAccessPoints(ssid);
            if (selected != null && excluded.Contains(selected.Bssid))
                throw new InvalidOperationException("该热点已屏蔽。可在高级设置中解除屏蔽后复测。");

            var previous = Native.GetCurrent(adapter);
            string suspect = null;
            if (selected == null && previous != null && previous.Ssid == ssid &&
                !string.IsNullOrEmpty(previous.Profile) && !excluded.Contains(previous.Bssid))
            {
                var health = WifiHealth.Check(adapter, token);
                if (health.Healthy && Matches(Native.GetCurrent(adapter), ssid, previous.Bssid))
                {
                    var result = new VerifiedConnection {
                        Adapter = adapter, Ssid = ssid, Bssid = previous.Bssid, Profile = previous.Profile,
                        Detail = health.Detail, Healthy = true, Gateway = health
                    };
                    if (Complete(result, checkInternet, progress, token))
                        return result;
                }
                else if (health.Conclusive)
                    suspect = previous.Bssid;
            }

            token.ThrowIfCancellationRequested();
            var profile = Native.FindProfile(adapter, ssid);
            if (savedOnly && string.IsNullOrEmpty(profile))
                throw new InvalidOperationException("Windows 中没有该 Wi-Fi 的已保存配置。");
            var preferred = history.GetGood(adapter, ssid);
            bool created = false;
            bool associated = false;
            bool changed = false;
            bool completed = false;
            AccessPoint cached = null;
            try
            {
                if (selected == null && !string.IsNullOrEmpty(profile) && !string.IsNullOrEmpty(preferred) &&
                    preferred != suspect && !excluded.Contains(preferred) && !IsBlocked(adapter, ssid, preferred))
                {
                    var nearby = Native.GetCachedAccessPoints(adapter, ssid);
                    cached = nearby.FirstOrDefault(ap => ap.Bssid == preferred && ap.Signal >= 45 &&
                        (ap.Secured || !PreferSecureAccessPoints(nearby, excluded)));
                    if (cached != null)
                    {
                        Report(progress, null, null, null, Rank(nearby, preferred));
                        var fast = TryConnect(adapter, ssid, profile, cached, progress, token, ref changed, out associated, protectOtherNetwork);
                        if (fast != null && Complete(fast, checkInternet, progress, token))
                        {
                            completed = true;
                            return fast;
                        }
                    }
                }

                var points = Scan(adapter, ssid, token);
                Report(progress, null, null, null, points);
                if (selected != null)
                    points = points.Where(ap => ap.Bssid == selected.Bssid).ToArray();
                if (points.Length == 0)
                    throw new InvalidOperationException(selected == null
                        ? "未扫描到「" + ssid + "」。请靠近热点后重试。"
                        : "选中的热点已不在扫描范围内。请刷新列表后重试。");

                if (selected == null)
                {
                    if (PreferSecureAccessPoints(points, excluded))
                        points = points.Where(ap => ap.Secured).ToArray();
                    points = Available(adapter, ssid, points, excluded, progress);
                    if (suspect != null)
                        points = points.OrderBy(ap => ap.Bssid == suspect).ToArray();
                }

                if (points.Length == 0)
                    throw new InvalidOperationException("附近的同名热点均已屏蔽或被临时跳过。请查看高级设置，或稍后再试。");

                if (string.IsNullOrEmpty(profile))
                {
                    if (!string.IsNullOrEmpty(password))
                        points = points.Where(ap => ap.Secured).ToArray();
                    var supported = points.FirstOrDefault(ap => ap.CanCreateProfile);
                    if (supported == null)
                        throw new InvalidOperationException("这些热点无法创建个人 Wi-Fi 配置。请核对网络名，或先用 Windows 保存对应配置。");
                    profile = Native.CreateProfile(adapter, ssid, password, supported);
                    created = true;
                    Report(progress, "已将 Wi-Fi 配置保存到 Windows。");
                }

                foreach (var ap in points)
                {
                    token.ThrowIfCancellationRequested();
                    if (cached != null && points.Length > 1 && ap.Bssid == cached.Bssid)
                        continue;

                    bool reached;
                    var result = TryConnect(adapter, ssid, profile, ap, progress, token, ref changed, out reached, protectOtherNetwork);
                    associated |= reached;
                    if (result != null && Complete(result, checkInternet, progress, token))
                    {
                        completed = true;
                        return result;
                    }
                }

                throw new InvalidOperationException(associated
                    ? "未找到通过 DHCP 和网关检查的热点。请查看列表中的结果。"
                    : "未能关联到指定热点。请核对 Wi-Fi 密码、Windows 配置和信号后重试。");
            }
            finally
            {
                if (!completed)
                {
                    if (changed)
                        RestorePrevious(adapter, ssid, previous, progress);
                    if (created && !associated)
                    {
                        try
                        {
                            Native.DiscardCreatedProfile(adapter, profile);
                        }
                        catch (Exception ex)
                        {
                            Report(progress, "本次创建的 Wi-Fi 配置清理失败：" + ex.Message);
                        }
                    }
                }
            }
        }

        private bool Complete(VerifiedConnection result, bool checkInternet, IProgress<WifiUpdate> progress,
                              CancellationToken token)
        {
            Report(progress, result.Detail, result.Bssid, "可用");
            if (checkInternet)
            {
                Report(progress, "已连接可用热点，正在检查公网…", result.Bssid, "可用");
                var internet = WifiHealth.CheckInternet(result.Adapter, token);
                result.Detail += "　" + internet.Detail;
            }

            if (!Matches(Native.GetCurrent(result.Adapter), result.Ssid, result.Bssid))
            {
                Report(progress, "检查时连接已切换，继续核验当前热点。", result.Bssid, "已漫游");
                return false;
            }

            RememberGood(result.Adapter, result.Ssid, result.Bssid);
            Report(progress, result.Detail, result.Bssid, "可用");
            return true;
        }

        private static bool PreferSecureAccessPoints(AccessPoint[] points, HashSet<string> excluded)
        {
            return points.Any(ap => ap.Secured && !excluded.Contains(ap.Bssid));
        }

        private static AccessPoint[] Rank(AccessPoint[] points, string preferred)
        {
            return points.OrderByDescending(ap => ap.Signal >= 45)
                         .ThenByDescending(ap => ap.Bssid == preferred)
                         .ThenByDescending(ap => ap.Signal / 15)
                         .ThenByDescending(ap => ap.Phy == 10 || ap.Phy == 11)
                         .ThenByDescending(ap => ap.Signal)
                         .ToArray();
        }

        public void Guard(VerifiedConnection connection, IProgress<WifiUpdate> progress, CancellationToken token)
        {
            var excluded = ExcludedAccessPoints(connection.Ssid);
            Report(progress, "守护已启动。");
            string roamingMessage;
            var roaming = RoamingSetting.TryLower(connection.Adapter, out roamingMessage);
            if (!string.IsNullOrEmpty(roamingMessage))
                Report(progress, roamingMessage);

            bool paused = false;
            bool sampled = false;
            bool recheckPublicAccess = false;
            WifiConnection observed = null;
            string lastGood = connection.Bssid;
            string lastSample = lastGood;
            int failures = 0;
            int disconnected = 0;
            DateTime nextProbe = DateTime.UtcNow.AddSeconds(8);
            DateTime nextRecovery = DateTime.MinValue;
            try
            {
                while (true)
                {
                    Pause(token, 2500);
                    var current = Native.GetCurrent(connection.Adapter);
                    if (!sampled || (observed == null ? current != null : !Matches(current, observed.Ssid, observed.Bssid)))
                    {
                        Observe(progress, current);
                        observed = current;
                        sampled = true;
                    }

                    if (current != null && current.Ssid != connection.Ssid)
                    {
                        if (!paused)
                            Report(progress, "当前使用「" + current.Ssid + "」，等待返回「" + connection.Ssid + "」。");
                        paused = true;
                        failures = 0;
                        disconnected = 0;
                        continue;
                    }

                    bool resumed = paused;
                    if (paused)
                    {
                        paused = false;
                        nextProbe = DateTime.MinValue;
                        nextRecovery = DateTime.MinValue;
                    }

                    bool currentExcluded = current != null && excluded.Contains(current.Bssid);
                    if (current == null)
                    {
                        recheckPublicAccess = true;
                        failures = 0;
                        if (++disconnected < 2)
                            continue;
                    }
                    else if (currentExcluded)
                    {
                        if (lastSample != current.Bssid || resumed || nextRecovery == DateTime.MinValue)
                            Report(progress, "Windows 已切到屏蔽的热点，正在寻找其他接入点。", current.Bssid, "已屏蔽");
                        lastSample = current.Bssid;
                        failures = 0;
                        disconnected = 0;
                    }
                    else
                    {
                        disconnected = 0;
                        if (lastSample != current.Bssid)
                        {
                            lastSample = current.Bssid;
                            failures = 0;
                            nextProbe = DateTime.MinValue;
                        }

                        if (DateTime.UtcNow < nextProbe)
                            continue;

                        bool knownBad = IsBlocked(connection.Adapter, connection.Ssid, current.Bssid);
                        var health = WifiHealth.Check(connection.Adapter, token);
                        if (!Matches(Native.GetCurrent(connection.Adapter), connection.Ssid, current.Bssid))
                            continue;
                        Observe(progress, current, health);
                        if (health.Healthy)
                        {
                            if (recheckPublicAccess)
                            {
                                var internet = WifiHealth.CheckPublicAccess(token);
                                if (!Matches(Native.GetCurrent(connection.Adapter), connection.Ssid, current.Bssid))
                                    continue;
                                Observe(progress, current, health, internet);
                                recheckPublicAccess = false;
                            }
                            if (resumed || knownBad || lastGood != current.Bssid || failures > 0)
                            {
                                RememberGood(connection.Adapter, connection.Ssid, current.Bssid);
                                Report(progress, health.Detail, current.Bssid, "可用");
                            }
                            lastGood = current.Bssid;
                            failures = 0;
                            nextProbe = DateTime.UtcNow.AddSeconds(10);
                            continue;
                        }

                        if (!health.Conclusive)
                            throw new InvalidOperationException(health.Detail);

                        recheckPublicAccess = true;

                        if (!knownBad)
                        {
                            if (++failures < 2)
                                continue;
                            Block(connection.Adapter, connection.Ssid, current.Bssid, health.Detail, progress);
                        }
                    }

                    if (DateTime.UtcNow < nextRecovery)
                        continue;

                    Report(progress, "正在寻找仍可用的热点…");
                    AccessPoint[] points;
                    try { points = Scan(connection.Adapter, connection.Ssid, token); }
                    catch (System.ComponentModel.Win32Exception ex)
                    {
                        if (ex.NativeErrorCode != unchecked((int)WifiNative.RadioPoweredDown)) throw;
                        nextRecovery = DateTime.UtcNow.AddSeconds(15);
                        Report(progress, "无线网卡暂不可用，守护稍后重试。");
                        continue;
                    }
                    Report(progress, null, null, null, points);
                    var afterScan = Native.GetCurrent(connection.Adapter);
                    if (afterScan != null &&
                        (afterScan.Ssid != connection.Ssid ||
                         (!excluded.Contains(afterScan.Bssid) && (current == null || afterScan.Bssid != current.Bssid))))
                        continue;

                    if (PreferSecureAccessPoints(points, excluded))
                        points = points.Where(ap => ap.Secured).ToArray();
                    var candidates = Available(connection.Adapter, connection.Ssid, points, excluded, progress)
                        .OrderByDescending(ap => ap.Bssid == lastGood).ToArray();
                    if (candidates.Length == 0)
                    {
                        nextRecovery = DateTime.UtcNow.AddSeconds(15);
                        Report(progress, currentExcluded
                            ? "当前仍在已屏蔽热点，暂时没有其他可尝试的热点。"
                            : "暂时没有可尝试的热点，守护会继续等待。");
                        continue;
                    }
                    bool recovered = false;
                    bool windowsSwitched = false;
                    var beforeAttempt = afterScan;
                    foreach (var ap in candidates)
                    {
                        token.ThrowIfCancellationRequested();
                        var connected = Native.GetCurrent(connection.Adapter);
                        if (connected != null && (connected.Ssid != connection.Ssid ||
                            (!excluded.Contains(connected.Bssid) && !IsBlocked(connection.Adapter, connection.Ssid, connected.Bssid) &&
                             (beforeAttempt == null || connected.Bssid != beforeAttempt.Bssid))))
                        {
                            windowsSwitched = true;
                            break;
                        }

                        beforeAttempt = connected;
                        bool changed = false;
                        bool associated;
                        var result = TryConnect(connection.Adapter, connection.Ssid, connection.Profile,
                                                ap, progress, token, ref changed, out associated, true);
                        if (result == null)
                            continue;

                        observed = Native.GetCurrent(connection.Adapter);
                        if (Matches(observed, result.Ssid, result.Bssid))
                            Observe(progress, observed, result.Gateway);
                        recheckPublicAccess = true;
                        RememberGood(connection.Adapter, connection.Ssid, ap.Bssid);
                        lastGood = ap.Bssid;
                        lastSample = ap.Bssid;
                        failures = 0;
                        disconnected = 0;
                        nextProbe = DateTime.UtcNow.AddSeconds(10);
                        Report(progress, "守护已恢复连接。　" + result.Detail, ap.Bssid, "网关已通");
                        recovered = true;
                        break;
                    }

                    if (windowsSwitched)
                        continue;

                    nextRecovery = DateTime.UtcNow.AddSeconds(recovered ? 8 : 15);
                    if (!recovered)
                        Report(progress, "暂时没有通过检查的热点，守护会继续等待。");
                }
            }
            finally
            {
                string stopReason = token.IsCancellationRequested ? "守护已停止。" : "";
                string restored = roaming == null ? "" : roaming.Restore();
                string message = stopReason + restored;
                if (progress != null && !string.IsNullOrEmpty(message))
                    progress.Report(new WifiUpdate { Message = message, Cleanup = true });
            }
        }

        private VerifiedConnection TryConnect(Guid adapter, string ssid, string profile, AccessPoint ap,
                                              IProgress<WifiUpdate> progress, CancellationToken token,
                                              ref bool changed, out bool associated, bool protectOtherNetwork)
        {
            associated = false;
            Report(progress, "正在连接 " + ap.Bssid + "…", ap.Bssid, "正在关联");
            var current = Native.GetCurrent(adapter);
            if (!Matches(current, ssid, ap.Bssid))
            {
                try
                {
                    token.ThrowIfCancellationRequested();
                    if (protectOtherNetwork && !CanAutoConnect(adapter, ssid))
                        return null;
                    changed = true;
                    if (current != null && current.Ssid == ssid)
                    {
                        Native.Disconnect(adapter);
                        var disconnect = Stopwatch.StartNew();
                        while (disconnect.ElapsedMilliseconds < 1500 && Native.GetCurrent(adapter) != null)
                            Pause(token, 150);
                    }
                    if (protectOtherNetwork && !CanAutoConnect(adapter, ssid))
                        return null;
                    Native.Connect(adapter, profile, ap.Mac);
                }
                catch (System.ComponentModel.Win32Exception ex)
                {
                    if (ex.NativeErrorCode == 5)
                        throw;
                    Report(progress, ex.Message, ap.Bssid, "连接请求失败");
                    return null;
                }
            }

            var association = Stopwatch.StartNew();
            while (!Matches(Native.GetCurrent(adapter), ssid, ap.Bssid))
            {
                if (association.ElapsedMilliseconds >= 6500)
                {
                    var actual = Native.GetCurrent(adapter);
                    Report(progress, actual != null && actual.Ssid == ssid
                        ? "驱动实际连接 " + actual.Bssid + "，指定热点未关联。"
                        : "等待该热点关联超时。", ap.Bssid, "未关联");
                    return null;
                }
                Pause(token, 200);
            }

            associated = true;
            Report(progress, "已关联 " + ap.Bssid + "，正在检查 DHCP 和网关…", ap.Bssid, "正在验收");
            string failure = "等待 DHCP 和网关检查超时。";
            var validation = Stopwatch.StartNew();
            do
            {
                token.ThrowIfCancellationRequested();
                if (!Matches(Native.GetCurrent(adapter), ssid, ap.Bssid))
                {
                    Report(progress, "验收过程中已离开该热点。", ap.Bssid, "已漫游");
                    return null;
                }

                var health = WifiHealth.Check(adapter, token);
                var verified = Native.GetCurrent(adapter);
                if (!Matches(verified, ssid, ap.Bssid))
                {
                    Report(progress, "验收过程中已离开该热点。", ap.Bssid, "已漫游");
                    return null;
                }

                if (health.Healthy)
                {
                    return new VerifiedConnection {
                        Adapter = adapter, Bssid = ap.Bssid, Ssid = ssid,
                        Profile = string.IsNullOrEmpty(verified.Profile) ? profile : verified.Profile,
                        Detail = health.Detail, Healthy = true, Gateway = health
                    };
                }

                if (!health.Conclusive)
                {
                    Report(progress, health.Detail, ap.Bssid, "本机无法验收");
                    throw new InvalidOperationException(health.Detail);
                }

                failure = health.Detail;
                Pause(token, 450);
            }
            while (validation.ElapsedMilliseconds < 6500);

            if (Matches(Native.GetCurrent(adapter), ssid, ap.Bssid))
                Block(adapter, ssid, ap.Bssid, failure, progress);
            else
                Report(progress, "验收过程中已离开该热点。", ap.Bssid, "已漫游");
            return null;
        }

        private void RestorePrevious(Guid adapter, string target, WifiConnection previous, IProgress<WifiUpdate> progress)
        {
            if (previous == null || string.IsNullOrEmpty(previous.Profile))
                return;

            try
            {
                var previousExclusions = ExcludedAccessPoints(previous.Ssid);
                if (previousExclusions.Contains(previous.Bssid))
                    return;

                var current = Native.GetCurrent(adapter);
                if (current != null &&
                    (Matches(current, previous.Ssid, previous.Bssid) || current.Ssid != target))
                    return;

                if (current != null && current.Ssid == previous.Ssid)
                    Native.Disconnect(adapter);
                Native.Connect(adapter, previous.Profile, previous.Mac);
                var timer = Stopwatch.StartNew();
                while (timer.ElapsedMilliseconds < 4500)
                {
                    if (Matches(Native.GetCurrent(adapter), previous.Ssid, previous.Bssid))
                    {
                        Report(progress, "已恢复原先的 Wi-Fi 连接。");
                        return;
                    }
                    Thread.Sleep(300);
                }

                if (previousExclusions.Count == 0 && !string.Equals(previous.Ssid, target, StringComparison.Ordinal))
                {
                    Native.Connect(adapter, previous.Profile, null);
                    Report(progress, "已请求 Windows 重连原先的 Wi-Fi。");
                }
                else
                    Report(progress, "已请求重连原热点，Windows 尚未确认。");
            }
            catch (Exception ex)
            {
                Report(progress, "恢复原 Wi-Fi 失败：" + ex.Message);
            }
        }

        private AccessPoint[] Available(Guid adapter, string ssid, AccessPoint[] points, HashSet<string> excluded,
                                        IProgress<WifiUpdate> progress)
        {
            var result = new List<AccessPoint>();
            foreach (var ap in points)
            {
                if (excluded.Contains(ap.Bssid))
                    Report(progress, null, ap.Bssid, "已屏蔽");
                else if (IsBlocked(adapter, ssid, ap.Bssid))
                    Report(progress, null, ap.Bssid, "临时跳过");
                else
                    result.Add(ap);
            }
            return result.ToArray();
        }

        private bool IsBlocked(Guid adapter, string ssid, string bssid)
        {
            var key = Key(adapter, ssid, bssid);
            DateTime until;
            if (!blacklist.TryGetValue(key, out until))
                until = history.GetBlockedUntil(adapter, ssid, bssid);
            if (until > DateTime.UtcNow)
                return true;
            blacklist.Remove(key);
            return false;
        }

        private void Block(Guid adapter, string ssid, string bssid, string failure, IProgress<WifiUpdate> progress)
        {
            DateTime until = DateTime.UtcNow.AddMinutes(5);
            blacklist[Key(adapter, ssid, bssid)] = until;
            history.SetBlocked(adapter, ssid, bssid, until);
            Report(progress, bssid + "：" + failure, bssid, "临时跳过");
        }

        private void RememberGood(Guid adapter, string ssid, string bssid)
        {
            blacklist.Remove(Key(adapter, ssid, bssid));
            history.ClearBlocked(adapter, ssid, bssid);
            history.SetGood(adapter, ssid, bssid);
        }

        private static Tuple<Guid, string, string> Key(Guid adapter, string ssid, string bssid)
        {
            return Tuple.Create(adapter, ssid, bssid);
        }

        private static bool Matches(WifiConnection current, string ssid, string bssid)
        {
            return current != null && current.Ssid == ssid &&
                   string.Equals(current.Bssid, bssid, StringComparison.OrdinalIgnoreCase);
        }

        private static void Pause(CancellationToken token, int milliseconds)
        {
            if (token.WaitHandle.WaitOne(milliseconds))
                token.ThrowIfCancellationRequested();
        }

        private static void Observe(IProgress<WifiUpdate> progress, WifiConnection current,
                                    LinkHealth gateway = null, LinkHealth publicAccess = null)
        {
            if (progress != null)
                progress.Report(new WifiUpdate { HasCurrentConnection = true, CurrentConnection = current,
                    Gateway = gateway, PublicAccess = publicAccess });
        }

        private static void Report(IProgress<WifiUpdate> progress, string message, string bssid = null,
                                   string verdict = null, AccessPoint[] points = null)
        {
            if (progress != null)
                progress.Report(new WifiUpdate { Message = message, Bssid = bssid, Verdict = verdict, Points = points });
        }

        public void Dispose()
        {
            if (native != null)
                native.Dispose();
        }
    }
}
