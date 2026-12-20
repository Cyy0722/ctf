// pwnkit 桌面工作台 —— 入口
// WinForms 壳 + WebView2（和 LovelySpark 一样用系统 WebView2 内核渲染前端），
// 内部拉起 pwnkit 自带的 python（python/python.exe -m pwnkit api），窗口关闭时一并结束。
namespace PwnKit.Desktop;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.ThreadException += (_, e) => ShowFatal(e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => ShowFatal(e.ExceptionObject as Exception);
        Application.Run(new MainForm(args));
    }

    private static void ShowFatal(Exception? ex)
    {
        if (ex == null) return;
        try
        {
            MessageBox.Show(ex.ToString(), "pwnkit 工作台 — 未处理异常",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        catch { /* ignore */ }
    }
}
