using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAssistant
{
    internal sealed class LinkHealth
    {
        public readonly bool Healthy;
        public readonly string Detail;
        public readonly bool Conclusive;
        public readonly int? LatencyMs;

        public LinkHealth(bool healthy, string detail, bool conclusive = true, int? latencyMs = null)
        {
            Healthy = healthy;
            Detail = detail;
            Conclusive = conclusive;
            LatencyMs = latencyMs;
        }
    }

    internal enum DiagnosticAction
    {
        None,
        Connect,
        Portal,
        Proxy
    }

    internal sealed class WifiDiagnosis
    {
        public readonly string Text;
        public readonly DiagnosticAction Action;

        public WifiDiagnosis(string text, DiagnosticAction action)
        {
            Text = text;
            Action = action;
        }
    }

    internal static class WifiHealth
    {
        private const int GatewayTimeout = 850;
        private const int InternetTimeout = 4500;
        private const string InternetHost = "www.microsoft.com";
        internal const string PortalPage = "http://www.msftconnecttest.com/redirect";
        private const int IpUnicastInterface = 31;

        public static LinkHealth Check(Guid adapter, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                IPInterfaceProperties properties;
                IPAddress address;
                LinkHealth failure = GetLease(adapter, out properties, out address);
                if (failure != null)
                    return failure;

                IPAddress gateway = properties.GatewayAddresses.Select(item => item.Address)
                    .FirstOrDefault(IsUsableV4);
                if (gateway == null)
                    return new LinkHealth(false, "已取得 IPv4，但缺少 IPv4 网关");

                int elapsed;
                bool reachable = PingGateway(address, gateway, out elapsed);
                token.ThrowIfCancellationRequested();
                return reachable
                    ? new LinkHealth(true, "已取得 IPv4，网关回应 Ping", true, elapsed)
                    : new LinkHealth(true, "已取得 IPv4 和网关，网关未回复 Ping");
            }
            catch (NetworkInformationException e)
            {
                return new LinkHealth(false, "读取网卡或检查网关失败（" + e.ErrorCode + "）", false);
            }
        }

        public static WifiDiagnosis Diagnose(Guid adapter, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var linkTask = Task.Run(() => Check(adapter, token), token);
            var directTask = Task.Run(() => CheckInternet(adapter, token), token);
            var systemTask = Task.Run(() => CheckPublicAccess(token), token);
            var portalTask = Task.Run(() => RequiresPortal(token), token);
            Task.WhenAll(linkTask, directTask, systemTask, portalTask).GetAwaiter().GetResult();
            LinkHealth link = linkTask.Result;
            LinkHealth direct = directTask.Result;
            LinkHealth system = systemTask.Result;
            DiagnosticAction action = DiagnosticAction.None;
            var result = new StringBuilder();
            if (link.Healthy && !system.Healthy && !direct.Healthy && portalTask.Result)
            {
                result.AppendLine("当前网络可能需要先在浏览器登录，登录后可复检。");
                action = DiagnosticAction.Portal;
            }
            else if (system.Healthy && direct.Healthy)
            {
                result.AppendLine("已验证 Wi-Fi 直连和系统访问网站。");
            }
            else if (system.Healthy)
            {
                result.AppendLine("系统可以访问网站。若应用有问题，可检查代理或 VPN 设置。");
                action = DiagnosticAction.Proxy;
            }
            else if (direct.Healthy)
            {
                result.AppendLine("Wi-Fi 可以直连检测网站。若浏览器仍打不开网页，可检查系统代理。");
                action = DiagnosticAction.Proxy;
            }
            else if (!link.Healthy && link.Conclusive)
            {
                result.AppendLine("尚未取得可用的 Wi-Fi 地址或网关。");
                action = DiagnosticAction.Connect;
            }
            else
            {
                result.AppendLine("暂未验证网站访问。可复检，或观察一段时间定位断流。");
            }
            result.AppendLine("无线连接  " + link.Detail);
            result.AppendLine("Wi-Fi 直连  " + direct.Detail);
            result.AppendLine("系统路径  " + system.Detail);
            return new WifiDiagnosis(result.ToString().TrimEnd(), action);
        }

        private static bool RequiresPortal(CancellationToken token)
        {
            var request = (HttpWebRequest)WebRequest.Create("http://www.msftconnecttest.com/connecttest.txt");
            request.Proxy = null;
            request.AllowAutoRedirect = false;
            request.Timeout = InternetTimeout;
            request.ReadWriteTimeout = InternetTimeout;
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
            using (deadline.Token.Register(request.Abort))
            {
                deadline.CancelAfter(InternetTimeout);
                try
                {
                    using (var response = (HttpWebResponse)request.GetResponse())
                    {
                        int status = (int)response.StatusCode;
                        if (status >= 300 && status < 400)
                            return !String.IsNullOrEmpty(response.Headers["Location"]);
                        if (status != 200) return false;
                        using (var reader = new StreamReader(response.GetResponseStream()))
                        {
                            char[] buffer = new char[128];
                            var prefix = new string(buffer, 0, reader.ReadBlock(buffer, 0, buffer.Length)).TrimStart();
                            return prefix.StartsWith("<html", StringComparison.OrdinalIgnoreCase) ||
                                prefix.StartsWith("<!doctype html", StringComparison.OrdinalIgnoreCase);
                        }
                    }
                }
                catch (WebException error)
                {
                    token.ThrowIfCancellationRequested();
                    using (var response = error.Response as HttpWebResponse)
                        return response != null && (int)response.StatusCode == 511;
                }
                catch (IOException)
                {
                    token.ThrowIfCancellationRequested();
                    return false;
                }
            }
        }

        public static LinkHealth CheckSystemInternet(CancellationToken token, string host = InternetHost)
        {
            token.ThrowIfCancellationRequested();
            var request = (HttpWebRequest)WebRequest.Create("https://" + host + "/");
            request.Method = "HEAD";
            request.AllowAutoRedirect = false;
            request.Timeout = InternetTimeout;
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
            using (deadline.Token.Register(request.Abort))
            {
                deadline.CancelAfter(InternetTimeout);
                try
                {
                    using (var response = (HttpWebResponse)request.GetResponse())
                        return ReportWebsiteStatus((int)response.StatusCode);
                }
                catch (WebException error)
                {
                    token.ThrowIfCancellationRequested();
                    using (var response = error.Response as HttpWebResponse)
                    {
                        if (response != null)
                            return new LinkHealth(false, "HTTPS 返回 " + (int)response.StatusCode);
                    }
                    if (deadline.IsCancellationRequested || error.Status == WebExceptionStatus.Timeout)
                        return new LinkHealth(false, "HTTPS 超时");
                    if (error.Status == WebExceptionStatus.NameResolutionFailure || error.Status == WebExceptionStatus.ProxyNameResolutionFailure)
                        return new LinkHealth(false, "DNS 解析失败（" + error.Status + "）");
                    return new LinkHealth(false, "HTTPS 失败（" + error.Status + "）");
                }
            }
        }

        public static LinkHealth CheckPublicAccess(CancellationToken token)
        {
            return CheckSystemInternet(token, "www.baidu.com");
        }

        public static LinkHealth CheckInternet(Guid adapter, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            string stage = "读取 Wi-Fi 地址";
            try
            {
                IPInterfaceProperties properties;
                IPAddress address;
                LinkHealth failure = GetLease(adapter, out properties, out address);
                if (failure != null)
                    return failure;

                using (CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    deadline.CancelAfter(InternetTimeout);
                    stage = "DNS 解析";
                    IAsyncResult lookup = Dns.BeginGetHostAddresses(InternetHost, null, null);
                    WaitFor(lookup, deadline.Token);
                    IPAddress[] destinations = Dns.EndGetHostAddresses(lookup)
                        .Where(item => item.AddressFamily == AddressFamily.InterNetwork).ToArray();
                    if (destinations.Length == 0)
                        return new LinkHealth(false, "外网检测域名没有 IPv4 记录");

                    stage = "建立 Wi-Fi TCP 连接";
                    using (Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    using (deadline.Token.Register(socket.Close))
                    {
                        socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IpUnicastInterface,
                            IPAddress.HostToNetworkOrder(properties.GetIPv4Properties().Index));
                        socket.Bind(new IPEndPoint(address, 0));
                        IAsyncResult connect = socket.BeginConnect(destinations, 443, null, null);
                        WaitFor(connect, deadline.Token);
                        socket.EndConnect(connect);

                        using (NetworkStream stream = new NetworkStream(socket, false))
                        using (SslStream tls = new SslStream(stream))
                        {
                            stage = "验证 HTTPS 证书";
                            tls.AuthenticateAsClient(InternetHost, null, SslProtocols.None, false);
                            stage = "读取 HTTPS 响应";
                            byte[] request = Encoding.ASCII.GetBytes(
                                "HEAD / HTTP/1.1\r\nHost: " + InternetHost + "\r\nConnection: close\r\n\r\n");
                            tls.Write(request, 0, request.Length);
                            byte[] reply = new byte[12];
                            int received = 0;
                            while (received < reply.Length)
                            {
                                int count = tls.Read(reply, received, reply.Length - received);
                                if (count == 0)
                                    break;
                                received += count;
                            }

                            string response = Encoding.ASCII.GetString(reply, 0, received);
                            if (response.StartsWith("HTTP/1.", StringComparison.Ordinal) &&
                                response.Length == reply.Length && response[8] == ' ' &&
                                response[9] >= '1' && response[9] <= '5' &&
                                Char.IsDigit(response[10]) && Char.IsDigit(response[11]))
                            {
                                int status = Int32.Parse(response.Substring(9, 3));
                                return ReportWebsiteStatus(status);
                            }
                            return new LinkHealth(false, "外网 HTTPS 响应格式异常");
                        }
                    }
                }
            }
            catch (Exception e)
            {
                token.ThrowIfCancellationRequested();
                if (e is OperationCanceledException || e is ObjectDisposedException)
                    return new LinkHealth(false, "外网检测超时（" + stage + "）");
                SocketException socketError = e as SocketException;
                if (socketError != null)
                    return new LinkHealth(false, "外网检测失败（" + stage + "，错误 " + socketError.ErrorCode + "）");
                if (e is AuthenticationException || e is IOException || e is NetworkInformationException)
                    return new LinkHealth(false, "外网检测失败（" + stage + "）");
                throw;
            }
        }

        private static LinkHealth ReportWebsiteStatus(int status)
        {
            return new LinkHealth(status >= 200 && status < 400, "HTTPS 返回 " + status);
        }

        private static void WaitFor(IAsyncResult result, CancellationToken token)
        {
            using (WaitHandle complete = result.AsyncWaitHandle)
            {
                WaitHandle.WaitAny(new[] { complete, token.WaitHandle });
                token.ThrowIfCancellationRequested();
            }
        }

        private static LinkHealth GetLease(Guid id, out IPInterfaceProperties properties, out IPAddress address)
        {
            properties = null;
            address = null;
            NetworkInterface adapter = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(item =>
                {
                    Guid guid;
                    return Guid.TryParse(item.Id, out guid) && guid == id;
                });
            if (adapter == null)
                return new LinkHealth(false, "找不到所选 Wi-Fi 网卡", false);
            if (adapter.OperationalStatus != OperationalStatus.Up)
                return new LinkHealth(false, "Wi-Fi 网卡暂未连通");
            if (!adapter.Supports(NetworkInterfaceComponent.IPv4))
                return new LinkHealth(false, "所选网卡未启用 IPv4", false);

            properties = adapter.GetIPProperties();
            IPv4InterfaceProperties ipv4 = properties.GetIPv4Properties();
            if (ipv4 == null)
                return new LinkHealth(false, "所选网卡未启用 IPv4", false);

            UnicastIPAddressInformation lease = properties.UnicastAddresses.FirstOrDefault(item =>
                IsUsableV4(item.Address) &&
                item.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred &&
                (!ipv4.IsDhcpEnabled || (item.PrefixOrigin == PrefixOrigin.Dhcp && item.DhcpLeaseLifetime > 0)));
            if (lease == null)
                return new LinkHealth(false, ipv4.IsDhcpEnabled ? "等待有效的 DHCP IPv4 租约" : "未取得可用的手动 IPv4 地址",
                    ipv4.IsDhcpEnabled);
            address = lease.Address;
            return null;
        }

        private static bool IsUsableV4(IPAddress address)
        {
            if (address.AddressFamily != AddressFamily.InterNetwork)
                return false;

            byte[] bytes = address.GetAddressBytes();
            return bytes[0] > 0 && bytes[0] < 224 && bytes[0] != 127 &&
                !(bytes[0] == 169 && bytes[1] == 254);
        }

        private static bool PingGateway(IPAddress source, IPAddress gateway, out int elapsed)
        {
            elapsed = 0;
            IntPtr handle = IcmpCreateFile();
            if (handle == new IntPtr(-1))
                throw new NetworkInformationException(Marshal.GetLastWin32Error());

            IntPtr reply = Marshal.AllocHGlobal(256);
            try
            {
                byte[] data = { 0x57, 0x69, 0x46, 0x69 };
                uint sourceAddress = BitConverter.ToUInt32(source.GetAddressBytes(), 0);
                uint destinationAddress = BitConverter.ToUInt32(gateway.GetAddressBytes(), 0);
                uint count = IcmpSendEcho2Ex(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    sourceAddress, destinationAddress, data, (ushort)data.Length, IntPtr.Zero,
                    reply, 256, GatewayTimeout);
                int error = count == 0 ? Marshal.GetLastWin32Error() : 0;
                if (error != 0 && (error < 11001 || error > 11050))
                    throw new NetworkInformationException(error);
                bool received = count > 0 && Marshal.ReadInt32(reply, 4) == 0 &&
                    unchecked((uint)Marshal.ReadInt32(reply)) == destinationAddress;
                if (received) elapsed = Marshal.ReadInt32(reply, 8);
                return received;
            }
            finally
            {
                Marshal.FreeHGlobal(reply);
                IcmpCloseHandle(handle);
            }
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern IntPtr IcmpCreateFile();

        [DllImport("iphlpapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IcmpCloseHandle(IntPtr handle);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint IcmpSendEcho2Ex(IntPtr handle, IntPtr replyEvent,
            IntPtr apcRoutine, IntPtr apcContext, uint source, uint destination,
            byte[] request, ushort requestSize, IntPtr options, IntPtr reply,
            uint replySize, uint timeout);
    }

    internal sealed class RoamingSetting : IDisposable
    {
        private readonly Guid adapter;
        private readonly int originalValue;
        private bool restored;

        private RoamingSetting(Guid adapter, int originalValue)
        {
            this.adapter = adapter;
            this.originalValue = originalValue;
        }

        public static string ConfigureLowest(Guid adapter)
        {
            if (adapter == Guid.Empty)
                return "请选择要设置的 Wi-Fi 网卡。";

            int result;
            try
            {
                string current = Run(adapter, "$p.RegistryValue[0]");
                if (current == "unsupported")
                {
                    result = 2;
                }
                else if (current == "0")
                {
                    result = 1;
                }
                else if (IsAdministrator())
                {
                    result = SaveLowest(adapter);
                }
                else
                {
                    ProcessStartInfo start = new ProcessStartInfo(System.Windows.Forms.Application.ExecutablePath,
                        "--set-roaming-lowest " + adapter.ToString("D"));
                    start.UseShellExecute = true;
                    start.Verb = "runas";
                    start.WindowStyle = ProcessWindowStyle.Hidden;
                    using (Process process = Process.Start(start))
                    {
                        if (process == null)
                            throw new InvalidOperationException();

                        process.WaitForExit();
                        result = process.ExitCode;
                    }
                }
            }
            catch (Exception e)
            {
                if (!IsSettingError(e))
                    throw;

                System.ComponentModel.Win32Exception error = e as System.ComponentModel.Win32Exception;
                if (error != null && error.NativeErrorCode == 1223)
                    return "已取消管理员授权。";
                result = 3;
            }

            switch (result)
            {
                case 0:
                    return "已将漫游主动性保存为最低档。驱动可能要等到下次重启网卡才应用。";
                case 1:
                    return "网卡已保存为最低漫游档位。驱动可能要等到下次重启网卡才应用。";
                case 2:
                    return "当前网卡驱动没有可识别的最低漫游档位。";
                default:
                    return "保存最低漫游档位失败。";
            }
        }

        public static int SaveLowest(Guid adapter)
        {
            try
            {
                if (!IsAdministrator())
                    return 3;
                if (adapter == Guid.Empty)
                    return 2;

                switch (Run(adapter, ChangeValue(null, 0)))
                {
                    case "changed": return 0;
                    case "already": return 1;
                    case "unsupported": return 2;
                    default: return 3;
                }
            }
            catch (Exception e)
            {
                if (!IsSettingError(e))
                    throw;

                return 3;
            }
        }

        public static RoamingSetting TryLower(Guid adapter, out string message)
        {
            if (!IsAdministrator())
            {
                message = "已启用 BSSID 守护。可用“漫游设为最低”保存受支持网卡的最低档位。";
                return null;
            }

            RoamingSetting setting = null;
            try
            {
                string current = Run(adapter, "'value=' + $p.RegistryValue[0]");
                int value;
                if (!current.StartsWith("value=", StringComparison.Ordinal) ||
                    !Int32.TryParse(current.Substring(6), out value) || value < 0 || value > 4)
                {
                    message = "已启用 BSSID 守护。当前网卡的最低漫游档位无法识别。";
                    return null;
                }
                if (value == 0)
                {
                    message = "网卡漫游主动性已是最低档。";
                    return null;
                }

                setting = new RoamingSetting(adapter, value);
                if (Run(adapter, ChangeValue(value, 0)) == "changed")
                {
                    message = "已写入最低漫游档位。网卡未重启，生效时间由驱动决定。";
                    return setting;
                }

                message = "已启用 BSSID 守护。网卡漫游档位已变化，跳过调整。";
                return null;
            }
            catch (Exception e)
            {
                if (!IsSettingError(e))
                    throw;

                string rollback = setting == null ? "" : setting.Restore();
                message = "已启用 BSSID 守护。写入最低漫游档位失败。" + rollback;
                return setting != null && !setting.restored ? setting : null;
            }
        }

        public string Restore()
        {
            if (restored)
                return "";

            try
            {
                string result = Run(adapter, ChangeValue(0, originalValue));
                if (result == "unsupported")
                    return "恢复漫游档位失败，请检查网卡高级属性。";
                restored = true;
                return result == "changed"
                    ? "已恢复原漫游档位。"
                    : "漫游档位已变化，保留当前设置。";
            }
            catch (Exception e)
            {
                if (!IsSettingError(e))
                    throw;

                return "恢复漫游档位失败，请检查网卡高级属性。";
            }
        }

        public void Dispose()
        {
            Restore();
        }

        private static bool IsAdministrator()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        private static bool IsSettingError(Exception error)
        {
            return error is System.ComponentModel.Win32Exception ||
                error is InvalidOperationException || error is IOException || error is TimeoutException;
        }

        private static string ChangeValue(int? expected, int replacement)
        {
            string check = expected.HasValue
                ? "if ($p.RegistryValue[0] -ne '" + expected.Value + "') { 'skipped'; exit }"
                : "if ($p.RegistryValue[0] -eq '" + replacement + "') { 'already'; exit }";
            return check + @"
Set-NetAdapterAdvancedProperty -InputObject $p -RegistryValue '" + replacement + @"' -NoRestart -Confirm:$false
$updated = & $readProperty
if ($null -eq $updated -or @($updated).Count -ne 1 -or @($updated.RegistryValue).Count -ne 1 -or $updated.RegistryValue[0] -ne '" + replacement + @"') { throw 'Could not verify roaming setting' }
'changed'";
        }

        private static string Run(Guid adapter, string operation)
        {
            string script = @"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$a = Get-NetAdapter -IncludeHidden | Where-Object { ($_.InterfaceGuid -as [Guid]) -eq [Guid]'" + adapter.ToString("D") + @"' }
if ($null -eq $a -or @($a).Count -ne 1 -or $a.InterfaceDescription -notmatch '\bIntel\b') { 'unsupported'; exit }
$readProperty = { Get-NetAdapterAdvancedProperty -Name ([WildcardPattern]::Escape($a.Name)) -RegistryKeyword 'RoamAggressiveness' -ErrorAction SilentlyContinue }
$p = & $readProperty
if ($null -eq $p -or @($p).Count -ne 1 -or @($p.RegistryValue).Count -ne 1 -or $p.RegistryValue[0] -notmatch '\A[0-4]\z' -or ($p.ValidRegistryValues -join ',') -ne '0,1,2,3,4') { 'unsupported'; exit }
" + operation;
            string exe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            ProcessStartInfo start = new ProcessStartInfo(exe, "-NoLogo -NoProfile -NonInteractive -EncodedCommand " +
                Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));
            start.UseShellExecute = false;
            start.CreateNoWindow = true;
            start.RedirectStandardOutput = true;
            using (Process process = Process.Start(start))
            {
                if (!process.WaitForExit(7500))
                {
                    try { process.Kill(); }
                    catch (InvalidOperationException) { }
                    throw new TimeoutException();
                }
                string result = process.StandardOutput.ReadToEnd().Trim();
                if (process.ExitCode != 0)
                    throw new InvalidOperationException();
                return result;
            }
        }
    }
}
