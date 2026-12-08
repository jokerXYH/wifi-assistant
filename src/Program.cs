using System;
using System.Threading;
using System.Windows.Forms;

namespace WifiAssistant
{
    internal static class Program
    {
        internal const string AppName = "WiFi修复助手";

        [STAThread]
        private static void Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--set-roaming-lowest")
            {
                Guid adapter;
                Environment.ExitCode = args.Length == 2 && Guid.TryParse(args[1], out adapter) && adapter != Guid.Empty
                    ? RoamingSetting.SaveLowest(adapter) : 3;
                return;
            }

            bool createdNew;
            using (Mutex mutex = new Mutex(true, "Local\\WifiAssistant_SingleInstance", out createdNew))
            {
                if (!createdNew)
                {
                    MessageBox.Show(
                        "「" + AppName + "」已经在运行中（请查看右下角系统托盘图标）。",
                        AppName,
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                    return;
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new MainForm(Array.IndexOf(args, "--auto-connect") >= 0));
            }
        }
    }
}
