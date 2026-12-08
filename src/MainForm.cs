using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace WifiAssistant
{
    internal sealed class MainForm : Form
    {
        private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string RunValueName = "WifiAssistant";
        private static readonly Color Surface = Palette(0xFFFFFF, SystemColors.Window);
        private static readonly Color Canvas = Palette(0xF3F6FA, SystemColors.Control);
        private static readonly Color Border = Palette(0xDCE5EF, SystemColors.WindowText);
        private static readonly Color Ink = Palette(0x17283E, SystemColors.WindowText);
        private static readonly Color Muted = Palette(0x4D6076, SystemColors.WindowText);
        private static readonly Color Accent = Palette(0x1659C5, SystemColors.Highlight);
        private static readonly Color AccentText = Palette(0xFFFFFF, SystemColors.HighlightText);
        private static readonly Color BlueSurface = Palette(0xE8F1FF, SystemColors.Window);
        private readonly WifiController controller = new WifiController();
        private readonly ComboBox adapters = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox ssid = new ComboBox { DropDownStyle = ComboBoxStyle.DropDown };
        private readonly Button refreshNearby = new Button { Text = "刷新附近 Wi-Fi" };
        private readonly Button smartConnect = new Button { Text = "智能连接" };
        private readonly Button diagnose = new Button { Text = "只检查网络" };
        private readonly Button observe = new Button { Text = "观察断流 60 秒" };
        private bool updatingNearby;
        private readonly TextBox password = new TextBox { UseSystemPasswordChar = true };
        private readonly Button scan = new Button { Text = "扫描热点" };
        private readonly Button connect = new Button { Text = "连接所选 Wi-Fi" };
        private readonly Button connectSelected = new Button { Text = "连接所选热点" };
        private readonly Button excludeSelected = new Button { Text = "屏蔽所选热点" };
        private readonly Button allowSelected = new Button { Text = "解除屏蔽" };
        private readonly Button navigation = new Button { Text = "高级设置" };
        private readonly Button lowestRoaming = new Button
        {
            Text = "漫游设为最低",
            AccessibleDescription = "持久保存，网卡不会立即重启；仅受支持的 Intel 网卡可用"
        };
        private readonly ToolTip actionTips = new ToolTip();
        private readonly Button cancel = new Button { Text = "取消" };
        private readonly CheckBox checkInternet = new CheckBox { Text = "连接时检查公网" };
        private readonly CheckBox guard = new CheckBox { Text = "后台守护", Checked = true };
        private readonly CheckBox autoConnect = new CheckBox { Text = "登录后自动连接并守护" };
        private readonly LinkLabel location = new LinkLabel { Text = "Windows 位置设置" };
        private readonly DataGridView points = new DataGridView();
        private readonly ListBox excludedList = new ListBox { IntegralHeight = false, AccessibleName = "已屏蔽热点列表" };
        private readonly Label status = new Label { AccessibleName = "最近操作" };
        private readonly Label connectionName = new Label { AccessibleName = "当前 Wi-Fi" };
        private readonly Label connectionDetail = new Label { AccessibleName = "当前热点和检查结果" };
        private readonly Label connectionQuality = new Label { AccessibleName = "无线连接质量" };
        private readonly Label guardStatus = new Label { AccessibleName = "后台守护状态" };
        private readonly Label scanStatus = new Label();
        private readonly Label exclusionStatus = new Label();
        private readonly Dictionary<string, string> verdicts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> exclusions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Panel homePage = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Margin = new Padding(0) };
        private readonly Panel advancedPage = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Margin = new Padding(0), Visible = false };
        private readonly NotifyIcon tray;
        private readonly ContextMenuStrip trayMenu;
        private CancellationTokenSource foregroundCancel;
        private CancellationTokenSource guardCancel;
        private Task foregroundTask = Task.FromResult(0);
        private Task guardTask = Task.FromResult(0);
        private VerifiedConnection verified;
        private WifiConnection currentConnection;
        private bool currentObserved;
        private LinkHealth gatewayHealth;
        private LinkHealth publicHealth;
        private bool checkingInternet;
        private string guardActivity;
        private string observationError;
        private bool showingAdvanced;
        private bool updatingPoints;
        private string roamingResult;
        private bool closing;
        private bool exitRequested;
        private bool readyToClose;

        public MainForm(bool automaticLaunch)
        {
            SuspendLayout();
            Text = Program.AppName;
            Icon = SystemIcons.Application;
            StartPosition = FormStartPosition.CenterScreen;
            Font = SystemFonts.MessageBoxFont;
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
            BackColor = Canvas;
            ForeColor = Ink;
            ClientSize = new Size(648, 462);
            MinimumSize = new Size(490, 450);

            foreach (Button button in new[] { navigation, refreshNearby, diagnose, observe, scan, connect, connectSelected, excludeSelected, allowSelected, lowestRoaming, cancel })
                StyleButton(button, false);
            StyleButton(smartConnect, true);
            actionTips.SetToolTip(lowestRoaming, lowestRoaming.AccessibleDescription);
            actionTips.SetToolTip(guard, "连接通过检查后在后台守护。开启时，关闭窗口会缩到系统托盘。");
            ConfigurePoints();
            homePage.Controls.Add(BuildHome());
            advancedPage.Controls.Add(BuildAdvanced());
            Panel content = new Panel { Dock = DockStyle.Fill, Margin = new Padding(0) };
            content.Controls.Add(homePage);
            content.Controls.Add(advancedPage);
            TableLayoutPanel layout = new TableLayoutPanel { ColumnCount = 1, RowCount = 3, Dock = DockStyle.Fill, Padding = new Padding(22, 15, 22, 15) };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.Controls.Add(BuildHeader(), 0, 0);
            layout.Controls.Add(content, 0, 1);
            layout.Controls.Add(BuildActivity(), 0, 2);
            Controls.Add(layout);
            ResumeLayout(true);

            trayMenu = new ContextMenuStrip();
            trayMenu.Items.Add("打开窗口", null, delegate { ShowWindow(); });
            trayMenu.Items.Add("操作指导", null, delegate { ShowWindow(); ShowOperationGuide(); });
            trayMenu.Items.Add("退出", null, delegate { exitRequested = true; Close(); });
            tray = new NotifyIcon { Icon = Icon, Text = Text, ContextMenuStrip = trayMenu };
            tray.DoubleClick += delegate { ShowWindow(); };
            Resize += delegate
            {
                if (WindowState == FormWindowState.Minimized && guardCancel != null && !closing)
                    HideToTray();
            };

            adapters.SelectedIndexChanged += delegate { ChangeTarget(true); };
            ssid.TextChanged += delegate { if (!updatingNearby) ChangeTarget(false); };
            refreshNearby.Click += delegate
            {
                var adapter = adapters.SelectedItem as WifiAdapter;
                if (adapter == null) return;
                StartForeground(async token =>
                {
                    SetStatus("正在扫描附近 Wi-Fi…");
                    string[] names = await LoadNearbyAsync(adapter.Id, true, token);
                    SetStatus(names.Length == 0 ? "未发现附近 Wi-Fi。" : "发现 " + names.Length + " 个 Wi-Fi。可在首页切换目标。");
                });
            };
            navigation.Click += delegate { ShowAdvanced(!showingAdvanced); };
            scan.Click += delegate { StartScan(); };
            smartConnect.Click += delegate
            {
                var adapter = adapters.SelectedItem as WifiAdapter;
                if (adapter == null || foregroundCancel != null || closing) return;
                smartConnect.Text = "检查中…";
                SetStatus("正在检查当前连接…");
                StartForeground(token => SmartConnectAsync(adapter.Id, token));
            };
            diagnose.Click += async delegate { await RunDiagnosticsAsync(false); };
            observe.Click += async delegate { await RunDiagnosticsAsync(true); };
            connect.Click += delegate { StartConnection(null); };
            connectSelected.Click += delegate
            {
                AccessPoint selected = SelectedPoint();
                if (selected != null) StartConnection(selected);
            };
            excludeSelected.Click += delegate
            {
                AccessPoint selected = SelectedPoint();
                if (selected != null) EditExclusion(selected.Bssid, true);
            };
            allowSelected.Click += delegate { EditExclusion(excludedList.SelectedItem as string, false); };
            lowestRoaming.Click += delegate { StartRoamingSetting(); };
            cancel.Click += delegate
            {
                if (foregroundCancel != null)
                {
                    foregroundCancel.Cancel();
                    SetStatus("正在取消，等待本轮操作收尾…");
                    RefreshActions();
                }
            };
            points.SelectionChanged += delegate { if (!updatingPoints) RefreshActions(); };
            excludedList.SelectedIndexChanged += delegate { RefreshActions(); };
            guard.CheckedChanged += delegate
            {
                if (guard.Checked) StartGuard();
                else if (guardCancel != null) guardCancel.Cancel();
                RefreshActions();
            };
            LoadAutoConnectSetting();
            autoConnect.Click += delegate { SaveAutoConnectSetting(); };
            location.LinkClicked += delegate { OpenLocationSettings(); };
            FormClosing += CloseAsync;
            Shown += delegate { StartForeground(token => InitializeAsync(token, automaticLaunch && autoConnect.Checked), automaticLaunch); };
            UpdateNetworkName();
            LoadExclusions();
            RefreshConnection();
            SetStatus("正在查找无线网卡…");
            RefreshActions();
        }

        private Control BuildHeader()
        {
            var header = new TableLayoutPanel { ColumnCount = 3, AutoSize = true, Dock = DockStyle.Top, Margin = new Padding(0, 0, 0, 13) };
            header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            Label title = Heading(Text, 17);
            title.Anchor = AnchorStyles.Left;
            header.Controls.Add(title, 0, 0);
            var guide = new Button { Text = "操作指导", Anchor = AnchorStyles.Right };
            StyleButton(guide, false);
            guide.Margin = new Padding(0, 0, 8, 0);
            guide.Click += delegate { ShowOperationGuide(); };
            header.Controls.Add(guide, 1, 0);
            navigation.Anchor = AnchorStyles.Right;
            header.Controls.Add(navigation, 2, 0);
            return header;
        }

        private void ShowOperationGuide()
        {
            MessageBox.Show(this,
                "智能连接\n打开时先检查当前 Wi-Fi。当前连接正常就继续使用。未连接或确认异常时，从附近已保存的 Wi-Fi 中挑选，验证地址和网关后再开始守护。也可在首页手动指定 Wi-Fi。\n\n" +
                "网络检查\n在首页选择「只检查网络」或「观察断流 60 秒」。结果可以复制成脱敏摘要，按提示打开登录页或代理设置。\n\n" +
                "后台守护\n保留「后台守护」勾选，连接通过网关检查后，助手会在连接异常时尝试恢复。守护中最小化或关闭窗口会收至右下角。双击托盘图标可重新打开窗口，右键选「退出」可停止守护。\n\n" +
                "排查热点\n在「高级设置」点击「扫描热点」，选中一行可连接或屏蔽。屏蔽后可在「已屏蔽热点」里解除。读取热点失败时，可打开「Windows 位置设置」检查权限。\n\n" +
                "登录后自动连接\n在高级设置勾选「登录后自动连接并守护」。有当前连接时优先守护它，未连接时从附近已保存的 Wi-Fi 中选择。",
                "操作指导", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private Control BuildHome()
        {
            var home = Stack(new Padding(0, 0, 0, 2));
            var connection = new TableLayoutPanel
            {
                ColumnCount = 2, RowCount = 4, AutoSize = true, Dock = DockStyle.Top,
                Padding = new Padding(18, 14, 18, 16), Margin = new Padding(0)
            };
            connection.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            connection.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            connection.RowStyles.Add(new RowStyle(SizeType.Absolute, 22));
            connection.RowStyles.Add(new RowStyle(SizeType.Absolute, 43));
            connection.RowStyles.Add(new RowStyle(SizeType.Absolute, 28));
            connection.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
            connection.Controls.Add(Caption("当前 Wi-Fi"), 0, 0);
            ConfigureLabel(connectionName, Ink);
            connectionName.Font = new Font(Font.FontFamily, 25, FontStyle.Bold);
            connectionName.Text = "正在读取…";
            connection.Controls.Add(connectionName, 0, 1);
            ConfigureLabel(connectionDetail, Muted);
            connectionDetail.Text = "正在查找无线网卡";
            connection.Controls.Add(connectionDetail, 0, 2);
            connection.SetColumnSpan(connectionDetail, 2);
            ConfigureLabel(connectionQuality, Muted);
            connection.Controls.Add(connectionQuality, 0, 3);
            connection.SetColumnSpan(connectionQuality, 2);
            smartConnect.Anchor = AnchorStyles.Right;
            smartConnect.Margin = new Padding(12, 0, 0, 0);
            connection.Controls.Add(smartConnect, 1, 1);
            Append(home, Card(connection, BlueSurface, 12));

            var protection = Stack(new Padding(16, 10, 16, 12));
            Append(protection, Field("手动选择 Wi-Fi", ssid));
            Append(protection, ButtonRow(connect, refreshNearby));
            Append(protection, ButtonRow(diagnose, observe));
            guard.AutoSize = true;
            guard.Font = new Font(Font, FontStyle.Bold);
            guard.Margin = new Padding(0, 0, 0, 3);
            Append(protection, guard);
            ConfigureLabel(guardStatus, Muted);
            Append(protection, guardStatus, 32);
            Append(home, Card(protection, Surface, 0));
            return home;
        }

        private Control BuildAdvanced()
        {
            var advanced = Stack(new Padding(0, 0, 4, 8));

            var network = Stack(new Padding(16, 12, 16, 14));
            Append(network, Heading("连接设置"));
            adapters.FormattingEnabled = true;
            adapters.Format += delegate(object sender, ListControlConvertEventArgs e) { e.Value = ((WifiAdapter)e.ListItem).Name; };
            Append(network, Field("无线网卡", adapters));
            Append(network, Field("密码（已有 Windows 配置时可留空）", password));
            Append(advanced, Card(network, Surface, 10));

            var nearby = Stack(new Padding(16, 12, 16, 14));
            Append(nearby, Heading("附近热点"));
            ConfigureLabel(scanStatus, Muted);
            Append(nearby, scanStatus, 26);
            Append(nearby, ButtonRow(scan, connectSelected, excludeSelected));
            Append(nearby, points, 135);
            Append(advanced, Card(nearby, Surface, 10));

            var blocked = Stack(new Padding(16, 12, 16, 14));
            Append(blocked, Heading("已屏蔽热点"));
            Append(blocked, Caption("屏蔽记录按 Wi-Fi 名称保存。选中一项可解除屏蔽。"), 26);
            excludedList.Dock = DockStyle.Fill;
            excludedList.Margin = new Padding(0, 0, 0, 8);
            excludedList.BorderStyle = BorderStyle.FixedSingle;
            Append(blocked, excludedList, 70);
            Append(blocked, ButtonRow(allowSelected));
            ConfigureLabel(exclusionStatus, Muted);
            Append(blocked, exclusionStatus, 36);
            Append(advanced, Card(blocked, Surface, 10));

            var options = Stack(new Padding(16, 12, 16, 14));
            Append(options, Heading("连接选项"));
            foreach (CheckBox option in new[] { checkInternet, autoConnect })
            {
                option.AutoSize = true;
                option.Margin = new Padding(0, 4, 0, 5);
                Append(options, option);
            }
            Append(options, Caption("公网检测可确认是否能访问外部网站。登录后优先沿用当前连接。"), 36);
            Append(options, ButtonRow(lowestRoaming));
            Append(options, Caption("受支持的网卡可降低漫游频率。设置会保存在 Windows。"), 26);
            location.AutoSize = true;
            location.LinkColor = Accent;
            location.Margin = new Padding(0, 5, 0, 0);
            Append(options, location);
            Append(options, Caption("若 Windows 拒绝读取热点信息，请检查位置权限。"), 24);
            Append(advanced, Card(options, Surface, 0));
            return advanced;
        }

        private Control BuildActivity()
        {
            var activity = new TableLayoutPanel
            {
                ColumnCount = 2, RowCount = 2, AutoSize = true, Dock = DockStyle.Top, Padding = new Padding(15, 9, 11, 9), Margin = new Padding(0)
            };
            activity.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            activity.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            activity.RowStyles.Add(new RowStyle(SizeType.Absolute, 20));
            activity.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
            activity.Controls.Add(Heading("最近操作"), 0, 0);
            ConfigureLabel(status, Muted);
            activity.Controls.Add(status, 0, 1);
            cancel.Anchor = AnchorStyles.Right;
            cancel.Visible = false;
            activity.Controls.Add(cancel, 1, 0);
            activity.SetRowSpan(cancel, 2);
            return Card(activity, Surface, 0, 10);
        }

        private static Color Palette(int rgb, Color highContrast)
        {
            return SystemInformation.HighContrast ? highContrast : Color.FromArgb(unchecked((int)0xFF000000) | rgb);
        }

        private static TableLayoutPanel Stack(Padding padding)
        {
            var stack = new TableLayoutPanel { ColumnCount = 1, AutoSize = true, Dock = DockStyle.Top, Margin = new Padding(0), Padding = padding };
            stack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            return stack;
        }

        private static void Append(TableLayoutPanel stack, Control control, int height = 0)
        {
            int row = stack.RowCount++;
            stack.RowStyles.Add(height == 0 ? new RowStyle(SizeType.AutoSize) : new RowStyle(SizeType.Absolute, height));
            stack.Controls.Add(control, 0, row);
        }

        private static Control Card(Control content, Color background, int spaceBelow, int spaceAbove = 0)
        {
            var card = Stack(new Padding(1));
            card.BackColor = Border;
            card.Margin = new Padding(0, spaceAbove, 0, spaceBelow);
            content.BackColor = background;
            Append(card, content);
            return card;
        }

        private Label Heading(string text, float size = 10)
        {
            return new Label
            {
                Text = text, AutoSize = true, ForeColor = Ink, Font = new Font(Font.FontFamily, size, FontStyle.Bold),
                Margin = new Padding(0, 0, 0, 4), UseMnemonic = false
            };
        }

        private static Label Caption(string text)
        {
            var label = new Label { Text = text };
            ConfigureLabel(label, Muted);
            return label;
        }

        private static void ConfigureLabel(Label label, Color color)
        {
            label.Dock = DockStyle.Fill;
            label.Margin = new Padding(0);
            label.ForeColor = color;
            label.UseMnemonic = false;
            label.AutoEllipsis = true;
        }

        private static Control Field(string title, Control input)
        {
            var field = Stack(new Padding(0));
            Append(field, new Label { Text = title, AutoSize = true, Margin = new Padding(0, 5, 0, 3) });
            input.Dock = DockStyle.Top;
            input.Margin = new Padding(0);
            input.AccessibleName = title;
            Append(field, input);
            return field;
        }

        private static Control ButtonRow(params Button[] buttons)
        {
            var row = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Dock = DockStyle.Top, Margin = new Padding(0) };
            foreach (Button button in buttons)
            {
                button.Margin = new Padding(0, 0, 7, 6);
                row.Controls.Add(button);
            }
            return row;
        }

        private void StyleButton(Button button, bool primary)
        {
            button.UseMnemonic = false;
            button.AutoSize = true;
            button.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            button.MinimumSize = primary ? new Size(144, 42) : new Size(68, 32);
            button.Padding = primary ? new Padding(20, 2, 20, 2) : new Padding(9, 1, 9, 1);
            button.Margin = new Padding(0);
            button.FlatStyle = FlatStyle.Flat;
            button.UseVisualStyleBackColor = false;
            button.FlatAppearance.BorderColor = primary ? Accent : Border;
            button.FlatAppearance.MouseOverBackColor = primary ? Palette(0x1049A6, SystemColors.Highlight) : BlueSurface;
            button.FlatAppearance.MouseDownBackColor = primary ? Palette(0x0D3D8C, SystemColors.Highlight) : Canvas;
            button.BackColor = primary ? Accent : Surface;
            button.ForeColor = primary ? AccentText : Ink;
            if (primary)
            {
                button.Font = new Font(Font.FontFamily, 11, FontStyle.Bold);
                button.EnabledChanged += delegate
                {
                    button.BackColor = button.Enabled ? Accent : Canvas;
                    button.FlatAppearance.BorderColor = button.Enabled ? Accent : Border;
                };
            }
        }

        private void ConfigurePoints()
        {
            points.Dock = DockStyle.Fill;
            points.Margin = new Padding(0);
            points.BackgroundColor = Surface;
            points.BorderStyle = BorderStyle.FixedSingle;
            points.GridColor = Border;
            points.EnableHeadersVisualStyles = false;
            points.ColumnHeadersDefaultCellStyle.BackColor = Canvas;
            points.ColumnHeadersDefaultCellStyle.ForeColor = Ink;
            points.DefaultCellStyle.BackColor = Surface;
            points.DefaultCellStyle.ForeColor = Ink;
            points.DefaultCellStyle.SelectionBackColor = Accent;
            points.DefaultCellStyle.SelectionForeColor = AccentText;
            points.ReadOnly = true;
            points.RowHeadersVisible = false;
            points.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            points.MultiSelect = false;
            points.AllowUserToAddRows = false;
            points.AllowUserToDeleteRows = false;
            points.AllowUserToResizeRows = false;
            points.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize;
            points.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            points.AccessibleName = "扫描到的 Wi-Fi 热点";
            AddColumn("BSSID", 29, 106);
            AddColumn("信号", 21, 76);
            AddColumn("频段", 12, 51);
            AddColumn("制式", 14, 61);
            AddColumn("检测结果", 24, 91);
        }

        private void AddColumn(string title, float weight, int minWidth)
        {
            points.Columns.Add(new DataGridViewTextBoxColumn
            {
                HeaderText = title, FillWeight = weight, MinimumWidth = minWidth, SortMode = DataGridViewColumnSortMode.NotSortable
            });
        }

        private async Task LoadAdaptersAsync(CancellationToken token)
        {
            WifiAdapter[] available = await Task.Run(() => controller.GetAdapters(), token);
            token.ThrowIfCancellationRequested();
            foreach (WifiAdapter adapter in available) adapters.Items.Add(adapter);
            if (available.Length != 0) adapters.SelectedIndex = 0;
            SetStatus(available.Length == 0 ? "没有找到无线网卡。打开 Wi-Fi 后，可在高级设置重新扫描。" : "无线网卡已就绪。");
        }

        private async Task InitializeAsync(CancellationToken token, bool connectAutomatically)
        {
            await LoadAdaptersAsync(token);
            if (adapters.Items.Count == 0) return;
            WifiConnection current = null;
            foreach (WifiAdapter adapter in adapters.Items)
            {
                WifiConnection observed = await Task.Run(() => controller.GetCurrentConnection(adapter.Id), token);
                if (observed == null || !IsValidNetworkName(observed.Ssid)) continue;
                current = observed;
                adapters.SelectedItem = adapter;
                break;
            }

            Guid selected = ((WifiAdapter)adapters.SelectedItem).Id;
            if (current != null)
            {
                ssid.Text = current.Ssid;
                Observe(current);
            }
            if (connectAutomatically) await SmartConnectAsync(selected, token);
        }

        private async Task RunDiagnosticsAsync(bool watch)
        {
            var adapter = adapters.SelectedItem as WifiAdapter;
            if (adapter == null || foregroundCancel != null || closing) return;
            WifiDiagnosis result = null;
            StartForeground(async token =>
            {
                if (watch)
                {
                    SetStatus("正在观察断流，可随时取消。");
                    var progress = new Progress<int>(seconds =>
                    {
                        if (!closing && !token.IsCancellationRequested)
                            SetStatus("正在观察断流 " + seconds + " / 60 秒");
                    });
                    string summary = await Task.Run(() => controller.ObserveConnection(adapter.Id,
                        TimeSpan.FromSeconds(60), progress, token), token);
                    result = new WifiDiagnosis(summary, DiagnosticAction.None);
                }
                else
                {
                    diagnose.Text = "只检查网络";
                    SetStatus("正在检查连接、网关和网站访问…");
                    result = await Task.Run(() => WifiHealth.Diagnose(adapter.Id, token), token);
                }
                SetStatus(watch ? "断流观察完成。" : "网络检查完成。");
            }, readOnly: true);
            await foregroundTask;
            if (closing || result == null) return;
            if (!ShowDiagnosticResult(watch ? "断流观察" : "网络检查", result)) return;

            if (result.Action == DiagnosticAction.Connect)
            {
                StartForeground(token => SmartConnectAsync(adapter.Id, token));
                return;
            }
            try
            {
                bool portal = result.Action == DiagnosticAction.Portal;
                Process.Start(portal ? WifiHealth.PortalPage : "ms-settings:network-proxy");
                if (portal)
                {
                    diagnose.Text = "登录后复检";
                    SetStatus("请在浏览器完成登录，再点「登录后复检」。");
                }
            }
            catch (Exception ex)
            {
                SetStatus("无法打开系统页面。" + ex.Message);
            }
        }

        private bool ShowDiagnosticResult(string title, WifiDiagnosis result)
        {
            using (var dialog = new Form
            {
                Text = title, StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(560, 330),
                MinimumSize = new Size(440, 260), Font = Font, ShowInTaskbar = false,
                MaximizeBox = false, MinimizeBox = false
            })
            {
                var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14), ColumnCount = 1, RowCount = 2 };
                layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
                layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                var details = new TextBox
                {
                    Text = result.Text, Multiline = true, ReadOnly = true, Dock = DockStyle.Fill,
                    ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window
                };
                var close = new Button { Text = "关闭", DialogResult = DialogResult.Cancel };
                var copy = new Button { Text = "复制脱敏摘要" };
                StyleButton(close, false);
                StyleButton(copy, false);
                copy.Click += delegate
                {
                    try
                    {
                        Clipboard.SetText(result.Text);
                        copy.Text = "已复制";
                    }
                    catch (System.Runtime.InteropServices.ExternalException)
                    {
                        copy.Text = "重试复制";
                    }
                };
                string nextText = result.Action == DiagnosticAction.Portal ? "打开登录页" :
                    result.Action == DiagnosticAction.Proxy ? "打开代理设置" :
                    result.Action == DiagnosticAction.Connect ? "智能连接" : null;
                var buttons = new FlowLayoutPanel
                {
                    AutoSize = true, Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft,
                    WrapContents = false, Padding = new Padding(0, 7, 0, 0)
                };
                buttons.Controls.Add(close);
                buttons.Controls.Add(copy);
                if (nextText != null)
                {
                    var next = new Button { Text = nextText, DialogResult = DialogResult.Yes };
                    StyleButton(next, true);
                    buttons.Controls.Add(next);
                }
                layout.Controls.Add(details, 0, 0);
                layout.Controls.Add(buttons, 0, 1);
                dialog.CancelButton = close;
                dialog.Controls.Add(layout);
                return dialog.ShowDialog(this) == DialogResult.Yes;
            }
        }

        private async Task SmartConnectAsync(Guid adapter, CancellationToken token)
        {
            SetStatus("正在检查当前连接和附近已保存的 Wi-Fi…");
            bool useInternetCheck = checkInternet.Checked;
            IProgress<WifiUpdate> progress = CreateProgress(token);
            smartConnect.Text = "检查中…";
            await LoadNearbyAsync(adapter, false, token);
            var result = await Task.Run(() => controller.SmartConnect(adapter, useInternetCheck, progress, token), token);
            if (!ssid.Items.Contains(result.Ssid)) ssid.Items.Insert(0, result.Ssid);
            ssid.Text = result.Ssid;
            await ShowConnectionResultAsync(result, token);
        }

        private async Task<string[]> LoadNearbyAsync(Guid adapter, bool refresh, CancellationToken token)
        {
            string[] names = await Task.Run(() => controller.NearbyNetworks(adapter, refresh, token), token);
            token.ThrowIfCancellationRequested();
            string target = ssid.Text;
            updatingNearby = true;
            try
            {
                ssid.Items.Clear();
                ssid.Items.AddRange(names);
                ssid.Text = target;
            }
            finally { updatingNearby = false; }
            return names;
        }

        private void LoadAutoConnectSetting()
        {
            try
            {
                using (RegistryKey run = Registry.CurrentUser.OpenSubKey(RunKeyPath))
                    autoConnect.Checked = run != null && run.GetValue(RunValueName) != null;
            }
            catch (Exception ex)
            {
                autoConnect.Enabled = false;
                autoConnect.AccessibleDescription = ex.Message;
            }
        }

        private void SaveAutoConnectSetting()
        {
            try
            {
                if (autoConnect.Checked)
                {
                    using (RegistryKey run = Registry.CurrentUser.CreateSubKey(RunKeyPath))
                        run.SetValue(RunValueName, "\"" + Application.ExecutablePath + "\" --auto-connect", RegistryValueKind.String);
                }
                else
                {
                    using (RegistryKey run = Registry.CurrentUser.OpenSubKey(RunKeyPath, true))
                        if (run != null) run.DeleteValue(RunValueName, false);
                }
            }
            catch (Exception ex)
            {
                autoConnect.Checked = !autoConnect.Checked;
                SetStatus("无法保存登录后自动连接设置。" + ex.Message);
            }
        }

        private void StartScan()
        {
            if (adapters.SelectedItem == null)
            {
                StartForeground(LoadAdaptersAsync);
                return;
            }
            Guid adapter;
            string target;
            if (!TryGetTarget(out adapter, out target)) return;
            StartForeground(async token =>
            {
                SetStatus("正在扫描「" + target + "」…");
                AccessPoint[] found = await Task.Run(() => controller.Scan(adapter, target, token), token);
                token.ThrowIfCancellationRequested();
                ShowPoints(found);
                SetStatus(found.Length == 0 ? "未发现「" + target + "」的热点。" : "找到 " + found.Length + " 个「" + target + "」热点。");
            });
        }

        private void EditExclusion(string bssid, bool excluded)
        {
            string target = ssid.Text;
            if (!IsValidNetworkName(target) || String.IsNullOrEmpty(bssid)) return;
            StartForeground(async token =>
            {
                await Task.Run(() =>
                {
                    token.ThrowIfCancellationRequested();
                    controller.SetAccessPointExcluded(target, bssid, excluded);
                }, token);
                verdicts.Remove(bssid);
                LoadExclusions();
                if (excluded && IsCurrentHotspot(target, bssid))
                {
                    gatewayHealth = null;
                    publicHealth = null;
                    RefreshConnection();
                }
                exclusionStatus.Text = excluded ? "已屏蔽 " + bssid + "，该热点将从连接候选中排除。" : "已解除 " + bssid + " 的屏蔽。";
                SetStatus(exclusionStatus.Text);
            });
        }

        private void StartRoamingSetting()
        {
            WifiAdapter selected = adapters.SelectedItem as WifiAdapter;
            if (selected == null) return;

            StartForeground(async token =>
            {
                SetStatus("正在保存最低漫游档位…");
                roamingResult = await Task.Run(() => RoamingSetting.ConfigureLowest(selected.Id), token);
                SetStatus(roamingResult);
            });
        }

        private void StartConnection(AccessPoint selected)
        {
            Guid adapter;
            string target;
            if (!TryGetTarget(out adapter, out target)) return;
            if (selected != null && exclusions.Contains(selected.Bssid))
            {
                SetStatus("此热点已屏蔽。解除屏蔽后可手动连接。");
                return;
            }
            string key = password.Text;
            bool useInternetCheck = checkInternet.Checked;
            StartForeground(token => ConnectAsync(adapter, target, key, selected, useInternetCheck, token));
        }

        private async Task ConnectAsync(Guid adapter, string target, string key, AccessPoint selected, bool useInternetCheck,
                                        CancellationToken token, bool protectOtherNetwork = false)
        {
            verified = null;
            gatewayHealth = null;
            publicHealth = null;
            RefreshConnection();
            SetStatus("正在验证「" + target + "」的接入点…");
            IProgress<WifiUpdate> progress = CreateProgress(token);
            verified = await Task.Run(() => controller.Connect(adapter, target, key, selected, useInternetCheck,
                                                               progress, token, protectOtherNetwork), token);
            if (verified != null) await ShowConnectionResultAsync(verified, token);
        }

        private async Task ShowConnectionResultAsync(VerifiedConnection result, CancellationToken token)
        {
            await RefreshObservationAsync();
            if (!IsCurrentHotspot(result.Ssid, result.Bssid))
            {
                verified = null;
                SetStatus("Windows 已切换热点，可重新运行智能连接。");
                return;
            }
            verified = result;
            gatewayHealth = result.Gateway;
            publicHealth = null;
            password.Clear();
            checkingInternet = true;
            RefreshConnection();
            SetStatus("已连接「" + result.Ssid + "」。正在检查系统公网…");
            try
            {
                var internet = await Task.Run(() => WifiHealth.CheckPublicAccess(token), token);
                await RefreshObservationAsync();
                if (IsCurrentHotspot(result.Ssid, result.Bssid)) publicHealth = internet;
                SetStatus(IsCurrentHotspot(result.Ssid, result.Bssid)
                    ? result.Detail + "　系统公网：" + internet.Detail
                    : "公网检查期间 Windows 已切换热点。");
            }
            finally
            {
                checkingInternet = false;
                RefreshConnection();
            }
        }

        private void StartForeground(Func<CancellationToken, Task> operation, bool hideOnSuccess = false, bool readOnly = false)
        {
            if (foregroundCancel != null || closing) return;
            roamingResult = null;
            foregroundCancel = new CancellationTokenSource();
            RefreshActions();
            foregroundTask = RunForegroundAsync(operation, foregroundCancel, hideOnSuccess, readOnly);
        }

        private async Task RunForegroundAsync(Func<CancellationToken, Task> operation, CancellationTokenSource cancellation,
                                               bool hideOnSuccess, bool readOnly)
        {
            try
            {
                try
                {
                    if (!readOnly)
                    {
                        if (guardCancel != null) guardCancel.Cancel();
                        await guardTask;
                    }
                    cancellation.Token.ThrowIfCancellationRequested();
                    await operation(cancellation.Token);
                }
                catch (OperationCanceledException) { SetStatus("操作已取消。"); }
                catch (Exception ex) { SetStatus(ex.Message); }
                if (!closing) await RefreshObservationAsync();
            }
            finally
            {
                foregroundCancel = null;
                cancellation.Dispose();
                smartConnect.Text = "智能连接";
                if (!readOnly) StartGuard();
                RefreshActions();
                if (hideOnSuccess && guardCancel != null) HideToTray();
            }
        }

        private void ChangeTarget(bool adapterChanged)
        {
            if (guardCancel != null) guardCancel.Cancel();
            verified = null;
            roamingResult = null;
            password.Clear();
            verdicts.Clear();
            points.Rows.Clear();
            UpdateNetworkName();
            LoadExclusions();
            RefreshScanStatus(points.Rows.Count);
            if (adapterChanged)
            {
                currentObserved = false;
                currentConnection = null;
                observationError = null;
                gatewayHealth = null;
                publicHealth = null;
                if (foregroundCancel == null) StartForeground(token => Task.FromResult(0));
            }
            if (foregroundCancel == null)
                SetStatus(IsValidNetworkName(ssid.Text) ? "已更新连接目标。" : "请填写有效的 Wi-Fi 名称，最长 32 字节。");
            RefreshActions();
        }

        private async Task RefreshObservationAsync()
        {
            WifiAdapter adapter = adapters.SelectedItem as WifiAdapter;
            if (adapter == null) return;
            try
            {
                Observe(await Task.Run(() => controller.GetCurrentConnection(adapter.Id)));
            }
            catch (Exception ex)
            {
                Observe(null);
                currentObserved = false;
                observationError = ex.Message;
                RefreshConnection();
            }
        }

        private void Observe(WifiConnection current)
        {
            if (current == null || !IsCurrentHotspot(current.Ssid, current.Bssid))
            {
                gatewayHealth = null;
                publicHealth = null;
            }
            currentConnection = current;
            currentObserved = true;
            observationError = null;
            RefreshConnection();
        }

        private bool IsCurrentHotspot(string target, string bssid)
        {
            return currentConnection != null && String.Equals(currentConnection.Ssid, target, StringComparison.Ordinal) &&
                String.Equals(currentConnection.Bssid, bssid, StringComparison.OrdinalIgnoreCase);
        }

        private void RefreshConnection()
        {
            if (!currentObserved)
            {
                connectionQuality.Text = "";
                connectionName.Text = foregroundCancel != null && String.IsNullOrEmpty(observationError) ? "正在读取…" : "连接状态未知";
                connectionDetail.Text = observationError ?? (adapters.SelectedItem == null ? "未检测到无线网卡" : "正在读取当前热点");
            }
            else if (currentConnection == null)
            {
                connectionQuality.Text = "";
                connectionName.Text = "尚未连接";
                connectionDetail.Text = "连接后会在这里显示热点及检查结果。";
            }
            else
            {
                connectionName.Text = currentConnection.Ssid;
                string gateway = gatewayHealth == null ? "网关待检测" : gatewayHealth.Healthy ? "网关可达" : "网关异常";
                string internet = checkingInternet ? "正在检测公网" : publicHealth == null ? "公网未检测" :
                    publicHealth.Healthy ? "系统公网可用" : "公网未确认";
                string association = IsCurrentHotspot(ssid.Text, currentConnection.Bssid) && exclusions.Contains(currentConnection.Bssid)
                    ? "已连接（热点已屏蔽）" : "已连接";
                connectionDetail.Text = association + "  ·  " + gateway + "  ·  " + internet;
                string latency = gatewayHealth != null && gatewayHealth.LatencyMs.HasValue ? "  ·  网关 " + gatewayHealth.LatencyMs.Value + " ms" : "";
                connectionQuality.Text = "信号 " + currentConnection.Signal + "%" + latency + "\n协商速率 ↓ " +
                    (currentConnection.RxRate / 1000.0).ToString("0.#") + " / ↑ " + (currentConnection.TxRate / 1000.0).ToString("0.#") + " Mbps";
            }
        }

        private void UpdateNetworkName()
        {
            string target = ssid.Text;
            connect.Text = target.Length > 0 && target.Length <= 12 ? "连接 " + target.Replace("\r", "").Replace("\n", "") : "连接所选 Wi-Fi";
            actionTips.SetToolTip(connect, IsValidNetworkName(target) ? "检查并连接到「" + target + "」的可用热点" : "请在首页选择或输入 Wi-Fi 名称");
        }

        private void ShowAdvanced(bool show)
        {
            showingAdvanced = show;
            advancedPage.Visible = show;
            homePage.Visible = !show;
            navigation.Text = show ? "返回首页" : "高级设置";
        }

        private void StartGuard()
        {
            if (!guard.Checked || verified == null || string.IsNullOrEmpty(verified.Profile) || closing || foregroundCancel != null || guardCancel != null) return;
            guardCancel = new CancellationTokenSource();
            guardActivity = null;
            tray.Visible = true;
            guardTask = RunGuardAsync(verified, guardCancel);
        }

        private async Task RunGuardAsync(VerifiedConnection connection, CancellationTokenSource cancellation)
        {
            bool stoppedByUser = false;
            try
            {
                IProgress<WifiUpdate> progress = CreateProgress(cancellation.Token, true);
                await Task.Run(() => controller.Guard(connection, progress, cancellation.Token));
                stoppedByUser = cancellation.IsCancellationRequested;
            }
            catch (OperationCanceledException) { stoppedByUser = true; }
            catch (Exception ex) { guardActivity = "守护已停止。" + ex.Message; }
            finally
            {
                guardCancel = null;
                cancellation.Dispose();
                if (!stoppedByUser && ReferenceEquals(verified, connection)) verified = null;
                if (Visible) tray.Visible = false;
                RefreshActions();
            }
        }

        private IProgress<WifiUpdate> CreateProgress(CancellationToken token, bool background = false)
        {
            return new Progress<WifiUpdate>(update =>
            {
                if (closing || IsDisposed) return;
                if (token.IsCancellationRequested && !update.Cleanup) return;
                if (update.HasCurrentConnection)
                {
                    Observe(update.CurrentConnection);
                    if (update.Gateway != null && currentConnection != null)
                    {
                        if (!update.Gateway.Healthy) publicHealth = null;
                        else if (update.PublicAccess != null) publicHealth = update.PublicAccess;
                        gatewayHealth = update.Gateway;
                        RefreshConnection();
                    }
                    RefreshGuard();
                }
                if (update.Points != null) ShowPoints(update.Points);
                if (!String.IsNullOrEmpty(update.Bssid) && !String.IsNullOrEmpty(update.Verdict))
                {
                    if (update.Verdict != "已屏蔽" && !exclusions.Contains(update.Bssid))
                    {
                        verdicts[update.Bssid] = update.Verdict;
                    }
                    RefreshPointVerdicts();
                }
                if (background && !String.IsNullOrEmpty(update.Message))
                {
                    guardActivity = update.Message;
                    RefreshGuard();
                }
                else if (!String.IsNullOrEmpty(update.Message))
                    SetStatus(String.IsNullOrEmpty(roamingResult) ? update.Message : roamingResult + Environment.NewLine + update.Message);
            });
        }

        private void LoadExclusions()
        {
            string target = ssid.Text;
            string previous = excludedList.SelectedItem as string;
            string[] blocked = IsValidNetworkName(target) ? controller.GetExcludedAccessPoints(target) : new string[0];
            exclusions.Clear();
            exclusions.UnionWith(blocked);
            excludedList.BeginUpdate();
            excludedList.Items.Clear();
            excludedList.Items.AddRange(blocked);
            if (previous != null) excludedList.SelectedItem = previous;
            excludedList.EndUpdate();
            exclusionStatus.Text = blocked.Length == 0 ? "此 Wi-Fi 暂无屏蔽记录。" : "已屏蔽 " + blocked.Length + " 个热点。";
            RefreshPointVerdicts();
        }

        private void RefreshPointVerdicts()
        {
            foreach (DataGridViewRow row in points.Rows)
            {
                AccessPoint point = row.Tag as AccessPoint;
                if (point == null) continue;
                string verdict = PointVerdict(point.Bssid);
                row.Cells[4].Value = verdict;
                row.Cells[4].ToolTipText = verdict;
            }
        }

        private string PointVerdict(string bssid)
        {
            if (exclusions.Contains(bssid)) return "已屏蔽";
            string verdict;
            return verdicts.TryGetValue(bssid, out verdict) ? verdict : "待检测";
        }

        private void RefreshScanStatus(int count)
        {
            scanStatus.Text = count == 0 ? "扫描后可选择同名热点。已屏蔽热点仍会列出。" :
                "找到 " + count + " 个同名热点。选中一行可连接或屏蔽。";
        }

        private void ShowPoints(AccessPoint[] scanned)
        {
            AccessPoint previous = SelectedPoint();
            updatingPoints = true;
            points.SuspendLayout();
            try
            {
                points.Rows.Clear();
                DataGridViewRow selected = null;
                foreach (AccessPoint point in scanned)
                {
                    string verdict = PointVerdict(point.Bssid);
                    int index = points.Rows.Add(point.Bssid, point.Signal + "% / " + point.Rssi + " dBm", point.Band, point.Standard, verdict);
                    DataGridViewRow row = points.Rows[index];
                    row.Tag = point;
                    row.Cells[4].ToolTipText = verdict;
                    if (previous != null && String.Equals(previous.Bssid, point.Bssid, StringComparison.OrdinalIgnoreCase))
                        selected = row;
                }
                points.ClearSelection();
                if (selected != null) selected.Selected = true;
            }
            finally
            {
                points.ResumeLayout();
                updatingPoints = false;
            }
            RefreshScanStatus(scanned.Length);
            RefreshActions();
        }

        private AccessPoint SelectedPoint()
        {
            return points.SelectedRows.Count == 1 ? points.SelectedRows[0].Tag as AccessPoint : null;
        }

        private bool TryGetTarget(out Guid adapter, out string target)
        {
            target = ssid.Text;
            WifiAdapter selected = adapters.SelectedItem as WifiAdapter;
            adapter = selected == null ? Guid.Empty : selected.Id;
            if (selected == null)
            {
                SetStatus("请先选择无线网卡。");
                return false;
            }
            if (!IsValidNetworkName(target))
            {
                SetStatus("请填写有效的 Wi-Fi 名称，最长 32 字节。");
                ssid.Focus();
                return false;
            }
            return true;
        }

        private static bool IsValidNetworkName(string target)
        {
            return !string.IsNullOrEmpty(target) && Encoding.UTF8.GetByteCount(target) <= 32;
        }

        private void RefreshActions()
        {
            bool idle = foregroundCancel == null && !closing;
            bool hasAdapter = adapters.SelectedItem != null;
            bool hasName = IsValidNetworkName(ssid.Text);
            bool hasTarget = idle && hasAdapter && hasName;
            AccessPoint selected = SelectedPoint();
            bool hasConnectableSelection = selected != null && !exclusions.Contains(selected.Bssid);
            adapters.Enabled = idle && adapters.Items.Count != 0;
            ssid.Enabled = idle;
            refreshNearby.Enabled = idle && hasAdapter;
            smartConnect.Enabled = idle && hasAdapter;
            diagnose.Enabled = idle && hasAdapter;
            observe.Enabled = idle && hasAdapter;
            password.Enabled = idle;
            scan.Enabled = idle && (!hasAdapter || hasName);
            scan.Text = hasAdapter ? "扫描热点" : "查找无线网卡";
            connect.Enabled = hasTarget;
            connectSelected.Enabled = hasTarget && hasConnectableSelection;
            excludeSelected.Enabled = hasTarget && hasConnectableSelection;
            allowSelected.Enabled = idle && hasName && excludedList.SelectedItem != null;
            lowestRoaming.Enabled = idle && hasAdapter;
            cancel.Visible = foregroundCancel != null && !closing;
            cancel.Enabled = !closing && foregroundCancel != null && !foregroundCancel.IsCancellationRequested;
            checkInternet.Enabled = idle;
            guard.Enabled = idle && (guardCancel == null || guard.Checked);
            RefreshConnection();
            RefreshGuard();
        }

        private void RefreshGuard()
        {
            if (!guard.Checked) guardStatus.Text = "已关闭。";
            else if (foregroundCancel != null && verified != null) guardStatus.Text = "操作结束后恢复守护。";
            else if (guardCancel == null) guardStatus.Text = guardActivity ?? "已开启，连接通过网关检查后开始守护。";
            else if (currentObserved && currentConnection == null) guardStatus.Text = "无线连接已断开，正在自动寻找可用热点。";
            else if (currentConnection != null && !String.Equals(currentConnection.Ssid, ssid.Text, StringComparison.Ordinal))
                guardStatus.Text = "等待切回「" + ssid.Text + "」。";
            else guardStatus.Text = guardActivity == null ? "守护中。关闭窗口后可从系统托盘返回。" : "守护中 · " + guardActivity;
            if (tray != null)
                tray.Text = Text + (guardCancel == null ? " · 守护未运行" : currentObserved && currentConnection == null
                    ? " · 断线恢复中" : currentConnection == null ? " · 守护中" : " · 守护中：" + currentConnection.Ssid);
        }

        private void SetStatus(string text)
        {
            if (closing) return;
            status.Text = text;
        }

        private void OpenLocationSettings()
        {
            try { Process.Start(new ProcessStartInfo("ms-settings:privacy-location") { UseShellExecute = true }); }
            catch (Exception ex) { SetStatus("无法打开 Windows 位置设置。" + ex.Message); }
        }

        private void ShowWindow()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
            if (guardCancel == null) tray.Visible = false;
        }

        private void HideToTray()
        {
            tray.Visible = true;
            Hide();
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            Size available = Screen.FromControl(this).WorkingArea.Size;
            MinimumSize = new Size(Math.Min(MinimumSize.Width, available.Width), Math.Min(MinimumSize.Height, available.Height));
            Size = new Size(Math.Min(Width, available.Width), Math.Min(Height, available.Height));
        }

        private async void CloseAsync(object sender, FormClosingEventArgs e)
        {
            if (readyToClose) return;
            if (closing)
            {
                e.Cancel = true;
                return;
            }
            if (!exitRequested && e.CloseReason == CloseReason.UserClosing && guardCancel != null)
            {
                e.Cancel = true;
                HideToTray();
                return;
            }
            if (foregroundCancel == null && guardCancel == null) return;
            e.Cancel = true;
            SetStatus("正在停止助手并恢复守护设置…");
            closing = true;
            RefreshActions();
            if (foregroundCancel != null) foregroundCancel.Cancel();
            if (guardCancel != null) guardCancel.Cancel();
            await Task.WhenAll(foregroundTask, guardTask);
            readyToClose = true;
            BeginInvoke(new Action(Close));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                tray.Visible = false;
                tray.Dispose();
                trayMenu.Dispose();
                actionTips.Dispose();
                controller.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
