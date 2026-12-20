using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace PwnKit.Desktop;

/// <summary>
/// 桌面工作台主窗口：
///   1) 找到 pwnkit 根目录（含 pwnkit/api.py + python/python.exe）
///   2) 用自带 python 拉起 `-m pwnkit api --port N`（随机 token 经环境变量传入）
///   3) 等 /health 就绪后，把 WebView2 指到 http://127.0.0.1:N/
///   4) 窗口关闭时杀掉后端进程树
/// </summary>
public sealed class MainForm : Form
{
    private readonly string[] _args;
    private Process? _backend;
    private readonly StringBuilder _log = new();
    private readonly object _logLock = new();
    private readonly string _logPath;
    private readonly WebView2 _web = new();
    private readonly Label _splash = new();
    private string _root = "";
    private string _url = "";
    private bool _allowDangerous;

    public MainForm(string[] args)
    {
        _args = args;
        Text = "pwnkit 工作台";
        Width = 1440;
        Height = 920;
        MinimumSize = new Size(980, 640);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(11, 16, 32);
        ForeColor = Color.FromArgb(229, 231, 235);
        Font = new Font("Microsoft YaHei UI", 10f);
        try
        {
            var ico = Path.Combine(AppContext.BaseDirectory, "PwnKit.ico");
            if (File.Exists(ico)) Icon = new Icon(ico);
        }
        catch { /* 图标缺失不影响启动 */ }

        _logPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "pwnkit-desktop", "backend.log");
        try { Directory.CreateDirectory(Path.GetDirectoryName(_logPath)!); } catch { }

        _splash.Dock = DockStyle.Fill;
        _splash.TextAlign = ContentAlignment.MiddleCenter;
        _splash.Text = "正在启动 pwnkit 后端…";
        _splash.BackColor = BackColor;
        _splash.ForeColor = ForeColor;
        _web.Dock = DockStyle.Fill;
        _web.Visible = false;
        Controls.Add(_web);
        Controls.Add(_splash);

        Shown += async (_, _) => await StartAsync();
        FormClosing += (_, _) => StopBackend();
    }

    // ------------------------------------------------------------------ 启动
    private async Task StartAsync()
    {
        try
        {
            // 桌面壳是操作员本人用的本机窗口：默认放行危险动作（exp/gdb:batch 等），--safe 可关闭
            _allowDangerous = !_args.Any(a => a == "--safe");
            _root = ResolveRoot();
            if (_root.Length == 0)
            {
                Fail("找不到 pwnkit 根目录（需要同时存在 pwnkit\\api.py 与 python\\python.exe）。\n" +
                     "请把 PwnKit.exe 放在 pwnkit 根目录里运行，或用 --root <目录> 指定。");
                return;
            }

            var port = PickFreePort();
            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
            if (!StartBackend(port, token))
            {
                Fail("pwnkit 后端启动失败：\n" + Tail(1600));
                return;
            }
            _url = $"http://127.0.0.1:{port}/";
            if (!await WaitHealthyAsync(port))
            {
                Fail("等待 pwnkit 后端就绪超时（/health 无响应）：\n" + Tail(1600));
                return;
            }
            await InitWebViewAsync();
        }
        catch (Exception ex)
        {
            Fail("启动失败：\n" + ex.Message);
        }
    }

    private string ResolveRoot()
    {
        for (int i = 0; i < _args.Length - 1; i++)
            if (_args[i] == "--root") return Path.GetFullPath(_args[i + 1]);

        foreach (var start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
        {
            var dir = new DirectoryInfo(start);
            for (int i = 0; i < 6 && dir != null; i++, dir = dir.Parent)
            {
                if (File.Exists(Path.Combine(dir.FullName, "pwnkit", "api.py")) &&
                    File.Exists(Path.Combine(dir.FullName, "python", "python.exe")))
                    return dir.FullName;
            }
        }
        return "";
    }

    private static int PickFreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int p = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return p;
    }

    private bool StartBackend(int port, string token)
    {
        var psi = new ProcessStartInfo
        {
            FileName = Path.Combine(_root, "python", "python.exe"),
            WorkingDirectory = _root,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("-X");
        psi.ArgumentList.Add("utf8");
        psi.ArgumentList.Add("-m");
        psi.ArgumentList.Add("pwnkit");
        psi.ArgumentList.Add("api");
        psi.ArgumentList.Add("--port");
        psi.ArgumentList.Add(port.ToString());
        if (_allowDangerous) psi.ArgumentList.Add("--allow-dangerous");
        psi.Environment["PWNKIT_API_TOKEN"] = token;
        psi.Environment["PYTHONUNBUFFERED"] = "1";

        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        proc.OutputDataReceived += (_, e) => Append(e.Data);
        proc.ErrorDataReceived += (_, e) => Append(e.Data);
        proc.Exited += (_, _) =>
        {
            if (!IsDisposed && Visible)
            {
                BeginInvoke(new Action(() =>
                {
                    if (!_exiting)
                        MessageBox.Show(this, "pwnkit 后端已退出（见日志：\n" + _logPath + "）\n\n" + Tail(800),
                            "pwnkit 工作台", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }));
            }
        };
        try
        {
            if (!proc.Start()) return false;
        }
        catch (Exception ex)
        {
            Append("spawn 失败: " + ex.Message);
            return false;
        }
        _backend = proc;
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        return true;
    }

    private async Task<bool> WaitHealthyAsync(int port)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
        for (int i = 0; i < 80; i++)
        {
            if (_backend is { HasExited: true }) return false;
            try
            {
                var s = await http.GetStringAsync($"http://127.0.0.1:{port}/health");
                if (s.Contains("\"ok\": true")) return true;
            }
            catch { /* 还没起来 */ }
            await Task.Delay(250);
        }
        return false;
    }

    // ------------------------------------------------------------------ WebView2
    private async Task InitWebViewAsync()
    {
        var udf = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "pwnkit-desktop", "webview2");
        var opts = new CoreWebView2EnvironmentOptions();
        var extra = Environment.GetEnvironmentVariable("PWNKIT_WEBVIEW_ARGS");
        if (!string.IsNullOrWhiteSpace(extra)) opts.AdditionalBrowserArguments = extra;

        var env = await CoreWebView2Environment.CreateAsync(null, udf, opts);
        await _web.EnsureCoreWebView2Async(env);

        var core = _web.CoreWebView2;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.AreDefaultContextMenusEnabled = true;
        core.Settings.AreDevToolsEnabled = true;
        core.Settings.IsZoomControlEnabled = true;
        core.Settings.AreBrowserAcceleratorKeysEnabled = true;
        core.DocumentTitleChanged += (_, _) =>
        {
            var t = core.DocumentTitle;
            if (!string.IsNullOrWhiteSpace(t)) Text = t;
        };
        core.NewWindowRequested += (_, e) =>
        {
            e.Handled = true;
            try { Process.Start(new ProcessStartInfo(e.Uri) { UseShellExecute = true }); } catch { }
        };
        core.NavigationCompleted += (_, e) =>
        {
            if (e.IsSuccess)
            {
                _splash.Visible = false;
                _web.Visible = true;
            }
            else if (e.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled)
            {
                _splash.Text = "页面加载失败：" + e.WebErrorStatus + "\n" + _url;
            }
        };
        _web.Source = new Uri(_url);
    }

    // ------------------------------------------------------------------ 其它
    private volatile bool _exiting;

    private void Fail(string msg)
    {
        _exiting = true;
        MessageBox.Show(this, msg, "pwnkit 工作台 — 启动失败",
            MessageBoxButtons.OK, MessageBoxIcon.Error);
        Close();
    }

    private void Append(string? line)
    {
        if (line == null) return;
        lock (_logLock)
        {
            if (_log.Length > 200_000) _log.Remove(0, 100_000);
            _log.AppendLine(line);
        }
        try { File.AppendAllText(_logPath, line + Environment.NewLine, Encoding.UTF8); } catch { }
    }

    private string Tail(int max)
    {
        string s;
        lock (_logLock) s = _log.ToString();
        return s.Length <= max ? s : s[^max..];
    }

    private void StopBackend()
    {
        _exiting = true;
        try
        {
            if (_backend is { HasExited: false })
            {
                _backend.Kill(entireProcessTree: true);
                _backend.WaitForExit(2000);
            }
        }
        catch { /* ignore */ }
        _backend = null;
    }
}
