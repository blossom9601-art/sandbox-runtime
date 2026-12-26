using System;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Sandbox.WindowsApp
{
    // Shared Windows frame from Stackflow. Keep native non-client hit tests,
    // snap layouts and the shell's own window menu, including on DPI changes.
    internal abstract class StackflowWindow : Form
    {
    bool integratedTitle;
    private WebView2 view;
    private int CaptionWidth = 138, CaptionHeight = 38;
    private Color captionEnd;

    [StructLayout(LayoutKind.Sequential)]
    struct Margins { public int left, right, top, bottom; }
    [DllImport("dwmapi.dll")]
    static extern int DwmExtendFrameIntoClientArea(IntPtr window, ref Margins margins);
    [DllImport("dwmapi.dll")]
    static extern bool DwmDefWindowProc(IntPtr window, int msg, IntPtr wParam, IntPtr lParam, out IntPtr result);
    [DllImport("user32.dll")]
    static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")]
    static extern bool IsZoomed(IntPtr window);
    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr window, int id, ref int value, int length);

    void CaptionTheme()
    {
        int mode = 1; // Both title gradients require light native controls.
        int color = ColorTranslator.ToWin32(captionEnd);
        DwmSetWindowAttribute(Handle,20,ref mode,4);  // DWMWA_USE_IMMERSIVE_DARK_MODE
        DwmSetWindowAttribute(Handle,35,ref color,4); // DWMWA_CAPTION_COLOR
        int text = ColorTranslator.ToWin32(Color.White);
        DwmSetWindowAttribute(Handle,36,ref text,4); // DWMWA_TEXT_COLOR
    }

    // Keep the OS hit targets and system menu. The Win32 caption renderer
    // supplies the button artwork, centred on the same line as the search box.
    sealed class CaptionBand : Control
    {
        readonly StackflowWindow host;
        int hover;
        public CaptionBand(StackflowWindow parent)
        {
            host = parent;
            TabStop = false;
            SetStyle(ControlStyles.Selectable, false);
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = host.captionEnd;
        }
        public void Highlight(int hit)
        {
            if (hover == hit) return;
            hover = hit;
            Invalidate();
        }
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x84) { m.Result = new IntPtr(-1); return; } // HTTRANSPARENT
            base.WndProc(ref m);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            int cell = Width / 3;
            if (cell <= 0 || Height < 1) return;
            int sz = Math.Max(14, (int)Math.Round(18.0 * cell / 46));
            for (int n = 0; n < 3; n++) {
                bool over = hover == (n == 0 ? 8 : n == 1 ? 9 : 20);
                if (over) {
                    using (var tint = new SolidBrush(n == 2 ? Color.FromArgb(210, 45, 58) :
                                  Color.FromArgb(45, Color.White)))
                        e.Graphics.FillRectangle(tint, cell*n, 0, cell, Height);
                }
                var glyph = n == 0 ? CaptionButton.Minimize : n == 2 ? CaptionButton.Close :
                            (IsZoomed(host.Handle) ? CaptionButton.Restore : CaptionButton.Maximize);
                // Mono draws the system glyph without a themed button border.
                using (var mask = new Bitmap(sz,sz)) {
                    using (var gr = Graphics.FromImage(mask)) {
                        gr.Clear(Color.White);
                        ControlPaint.DrawCaptionButton(gr, new Rectangle(0,0,sz,sz),glyph,
                            ButtonState.Flat | (ButtonState)0x8000 | ButtonState.Normal);
                    }
                    int edge = Math.Max(2,sz/7);
                    for(int y=0;y<sz;y++) for(int x=0;x<sz;x++) {
                        bool inner = y >= edge && x >= edge && y < sz-edge && x < sz-edge;
                        mask.SetPixel(x,y,inner && mask.GetPixel(x,y).R < 115 ? Color.White : Color.Transparent);
                    }
                    int offset = glyph == CaptionButton.Minimize ? -(int)Math.Round(4.0*cell/46) : 0;
                    e.Graphics.DrawImageUnscaled(mask, cell*n + (cell-sz)/2, (Height-sz)/2 + offset);
                }
            }
        }
    }
    CaptionBand captionBand;
    private int pressedCaption;
    [DllImport("user32.dll")]
    static extern bool PostMessage(IntPtr window, int msg, IntPtr wParam, IntPtr lParam);

    private int CaptionHit(Point pos) {
        int d = ClientSize.Width - pos.X;
        if (pos.Y < 0 || pos.Y >= CaptionHeight || d < 1 || d > CaptionWidth) return 0;
        return d <= CaptionWidth / 3 ? 20 : d <= 2 * CaptionWidth / 3 ? 9 : 8;
    }

    void ClipCaption()
    {
        if(!integratedTitle || view == null || view.IsDisposed || view.Width < 1 || view.Height < 1) return;
        using (var g=view.CreateGraphics()) {
            CaptionWidth = 3 * (int)Math.Round(46 * g.DpiX / 96.0);
            CaptionHeight = (int)Math.Round(38 * g.DpiY / 96.0);
        }
        var region = new Region(view.ClientRectangle);
        region.Exclude(new Rectangle(view.Width - CaptionWidth, 0, CaptionWidth, CaptionHeight));
        if(!IsZoomed(Handle)) region.Exclude(new Rectangle(0,0,Math.Max(0,view.Width - CaptionWidth),4));
        view.Region = region;
        if (captionBand != null && !captionBand.IsDisposed) {
            captionBand.SetBounds(view.Right - CaptionWidth, view.Top, CaptionWidth, CaptionHeight);
            captionBand.BringToFront();
            captionBand.Invalidate();
        }
    }

    protected override void WndProc(ref Message m)
    {
        if (captionBand != null && !captionBand.IsDisposed) {
            if (m.Msg == 0xA0) captionBand.Highlight(m.WParam.ToInt32());
            // Retain the non-client hit codes for the OS snap menu. Commit only
            // on release inside the same cell, including its lower half.
            if (m.Msg == 0xA1 || m.Msg == 0xA3 || m.Msg == 0x201) {
                int hit = CaptionHit(PointToClient(System.Windows.Forms.Cursor.Position));
                if (hit != 0) {
                    pressedCaption = hit;
                    Capture = true;
                    m.Result = IntPtr.Zero;
                    return;
                }
            }
            if ((m.Msg == 0x202 || m.Msg == 0xA2) && pressedCaption != 0) {
                int hit = pressedCaption;
                pressedCaption = 0;
                Capture = false;
                captionBand.Highlight(0);
                if (CaptionHit(PointToClient(System.Windows.Forms.Cursor.Position)) == hit) {
                    int cmd = hit == 20 ? 0xF060 : hit == 8 ? 0xF020 :
                        IsZoomed(Handle) ? 0xF120 : 0xF030;
                    PostMessage(Handle, 0x112, new IntPtr(cmd), IntPtr.Zero);
                }
                m.Result = IntPtr.Zero;
                return;
            }
            if (m.Msg == 0x215 || m.Msg == 0x1F) pressedCaption = 0;
            if (m.Msg == 0x2A2 || m.Msg == 0x200 || m.Msg == 0x86) captionBand.Highlight(0);
        }
        const int WM_NCCALCSIZE = 0x83, WM_NCHITTEST = 0x84;
        if(integratedTitle && m.Msg == WM_NCCALCSIZE && m.WParam != IntPtr.Zero) {
            int left = Marshal.ReadInt32(m.LParam);
            int top = Marshal.ReadInt32(m.LParam, 4);
            base.WndProc(ref m);
            // A maximized window extends past the monitor by the sizing border.
            if(IsZoomed(m.HWnd)) top += Marshal.ReadInt32(m.LParam) - left;
            Marshal.WriteInt32(m.LParam, 4, top);
            m.Result = IntPtr.Zero;
            return;
        }
        if(integratedTitle && m.Msg == WM_NCHITTEST) {
            var p = PointToClient(new Point(unchecked((int)m.LParam.ToInt64())));
            int fromRight = ClientSize.Width - p.X;
            if(p.Y >= 0 && p.Y < CaptionHeight && fromRight > 0 && fromRight <= CaptionWidth) {
                // DWM can return HTCLIENT for its own buttons on a maximized custom frame.
                // Return non-client hit targets; Windows still tracks clicks, hover and snap.
                const int HTCLOSE = 20, HTMAXBUTTON = 9, HTMINBUTTON = 8;
                m.Result = new IntPtr(fromRight <= CaptionWidth / 3 ? HTCLOSE :
                    fromRight <= 2 * CaptionWidth / 3 ? HTMAXBUTTON : HTMINBUTTON);
                return;
            }
            if(p.Y>=0 && p.Y<4 && !IsZoomed(m.HWnd)) {m.Result = new IntPtr(12); return;}
        }
        if(integratedTitle && (m.Msg == WM_NCHITTEST || m.Msg == 0x2A2 ||
            (m.Msg >= 0xA0 && m.Msg <= 0xAD))) {
            IntPtr result;
            if(DwmDefWindowProc(m.HWnd,m.Msg,m.WParam,m.LParam,out result)) {
                m.Result = result; return;
            }
        }
        base.WndProc(ref m);
    }


        protected virtual void ExitApplication() { Close(); }

        protected async System.Threading.Tasks.Task UseStackflowFrame(WebView2 surface, Color tint)
        {
            if (integratedTitle || IsDisposed || surface == null || surface.IsDisposed) return;
            view = surface;
            captionEnd = tint;
            var core = view.CoreWebView2;
            core.WindowCloseRequested += delegate {
                if (!IsDisposed && !Disposing && IsHandleCreated)
                    BeginInvoke(new Action(ExitApplication));
            };
            try { core.Settings.IsNonClientRegionSupportEnabled = true; }
            catch (NotImplementedException) { return; }
            catch (COMException) { return; }
            // The document only reserves geometry. No bridge to privileged commands.
            await core.AddScriptToExecuteOnDocumentCreatedAsync(@"(() => {
              if (window.top !== window) return;
              const bind = () => {
                const root = document.documentElement;
                root.dataset.runtimeCaption = '';
                const bar = document.querySelector('.native-global-topbar, .scope-bar');
                if (bar) {
                  bar.style.setProperty('-webkit-app-region','drag','important');
                  bar.style.setProperty('app-region','drag','important');
                  bar.style.setProperty('padding-right','148px','important');
                  for (const item of bar.querySelectorAll('button,input,select,a,#header-search,.sf-switch,.toolbar')) {
                    item.style.setProperty('-webkit-app-region','no-drag','important');
                    item.style.setProperty('app-region','no-drag','important');
                  }
                }
                // Sign-in, setup and the welcome screen do not contain the product bar.
                for (const host of document.querySelectorAll('#login-shell,#runtime-welcome,#identity-setup-shell')) {
                  const handle = document.createElement('div');
                  handle.setAttribute('aria-hidden','true');
                  handle.style.cssText = 'position:fixed;inset:0 0 auto 0;height:38px;z-index:9999;-webkit-app-region:drag;app-region:drag;background:linear-gradient(105deg,#192f50,CAPTION_COLOR)';
                  host.prepend(handle);
                }
              };
              if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',bind,{once:true});
              else bind();
            })()".Replace("CAPTION_COLOR",ColorTranslator.ToHtml(tint)));
            if (IsDisposed || view.IsDisposed) return;
            var margins = new Margins { top = 0 };
            if (DwmExtendFrameIntoClientArea(Handle,ref margins) != 0) return;
            integratedTitle = true;
            CaptionTheme();
            BackColor = captionEnd;
            captionBand = new CaptionBand(this);
            view.Parent.Controls.Add(captionBand);
            view.SizeChanged += (s,e) => ClipCaption();
            SetWindowPos(Handle,IntPtr.Zero,0,0,0,0,0x37);
            ClipCaption();
        }
    }

    internal sealed class WebConsoleWindow : StackflowWindow
    {
        private const string ConsoleHost = "sandbox.local";
        private const int MaximumManifestBytes = 512 * 1024;
        private const int MaximumCliCommandCharacters = 8192;
        private const int MaximumCliArguments = 64;
        private const int MaximumCliArgumentCharacters = 2048;
        private static readonly Regex SafeResourceName = new Regex(
            "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$",
            RegexOptions.CultureInvariant);
        private static readonly Regex SafeReceiptDigest = new Regex(
            "^sha256:[a-f0-9]{64}$",
            RegexOptions.CultureInvariant);

        private readonly AppConfiguration configuration;
        private readonly JavaScriptSerializer serializer =
            new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 };
        private WebView2 webView;
        private Label loadingLabel;
        private string selectedOciFolder;
        private string selectedWorkloadAdmission;
        private string selectedWasm;
        private readonly object imageCreateLock = new object();
        private readonly Dictionary<string, object> imageCreateResults = new Dictionary<string, object>();

        public WebConsoleWindow(AppConfiguration configuration)
        {
            this.configuration = configuration;
            Text = "Sandbox Execution Runtime Console";
            StartPosition = FormStartPosition.CenterScreen;
            MinimumSize = new Size(980, 680);
            Size = new Size(1440, 900);
            BackColor = Color.FromArgb(243, 246, 250);
            Font = new Font("Segoe UI", 9f);
            KeyPreview = true;
            try
            {
                Icon = Icon.ExtractAssociatedIcon(
                    System.Reflection.Assembly.GetExecutingAssembly().Location);
            }
            catch { }

            loadingLabel = new Label
            {
                Dock = DockStyle.Fill,
                Text = "Initializing Sandbox Execution Runtime Console…",
                TextAlign = ContentAlignment.MiddleCenter,
                ForeColor = Color.FromArgb(83, 97, 118),
                BackColor = BackColor,
                Font = new Font("Segoe UI Semibold", 10f)
            };
            Controls.Add(loadingLabel);
            Shown += async delegate { await InitializeAsync(); };
            FormClosed += delegate
            {
                if (webView != null) webView.Dispose();
            };
        }

        private async Task InitializeAsync()
        {
            try
            {
                string consoleRoot = Path.Combine(
                    configuration.Root, "src", "console");
                string index = Path.Combine(consoleRoot, "index.html");
                if (!File.Exists(index))
                {
                    throw new FileNotFoundException(
                        "The Sandbox web console is missing.", index);
                }

                string userData = Path.Combine(
                    Environment.GetFolderPath(
                        Environment.SpecialFolder.LocalApplicationData),
                    "SandboxRuntimeSourceCommunity", "webview2");
                Directory.CreateDirectory(userData);

                webView = new WebView2
                {
                    Dock = DockStyle.Fill,
                    DefaultBackgroundColor = BackColor
                };
                Controls.Add(webView);
                webView.BringToFront();

                CoreWebView2Environment environment =
                    await CoreWebView2Environment.CreateAsync(null, userData);
                await webView.EnsureCoreWebView2Async(environment);
                ConfigureSecurity(consoleRoot);
                webView.CoreWebView2.WebMessageReceived += OnWebMessageReceived;
                await UseStackflowFrame(webView, Color.FromArgb(52,78,145));
                webView.CoreWebView2.NavigationCompleted +=
                    delegate(object sender, CoreWebView2NavigationCompletedEventArgs args)
                    {
                        if (args.IsSuccess && loadingLabel != null)
                        {
                            Controls.Remove(loadingLabel);
                            loadingLabel.Dispose();
                            loadingLabel = null;
                        }
                    };
                webView.CoreWebView2.Navigate(
                    "https://" + ConsoleHost + "/index.html");
            }
            catch (Exception exception)
            {
                ShowInitializationError(exception);
            }
        }

        private void ConfigureSecurity(string consoleRoot)
        {
            CoreWebView2 core = webView.CoreWebView2;
            bool devTools = String.Equals(
                Environment.GetEnvironmentVariable(
                    "SANDBOX_WEBVIEW_DEVTOOLS"),
                "1",
                StringComparison.Ordinal);
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.AreDevToolsEnabled = devTools;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsBuiltInErrorPageEnabled = false;
            core.Settings.IsZoomControlEnabled = false;
            core.Settings.AreBrowserAcceleratorKeysEnabled = devTools;
            core.Settings.IsPasswordAutosaveEnabled = false;
            core.Settings.IsGeneralAutofillEnabled = false;
            core.SetVirtualHostNameToFolderMapping(
                ConsoleHost,
                consoleRoot,
                CoreWebView2HostResourceAccessKind.DenyCors);
            core.NavigationStarting +=
                delegate(object sender, CoreWebView2NavigationStartingEventArgs args)
                {
                    Uri uri;
                    if (!Uri.TryCreate(args.Uri, UriKind.Absolute, out uri) ||
                        !String.Equals(
                            uri.Scheme, Uri.UriSchemeHttps,
                            StringComparison.OrdinalIgnoreCase) ||
                        !String.Equals(
                            uri.Host, ConsoleHost,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        args.Cancel = true;
                    }
                };
            core.NewWindowRequested +=
                delegate(object sender, CoreWebView2NewWindowRequestedEventArgs args)
                {
                    args.Handled = true;
                };
            core.PermissionRequested +=
                delegate(object sender, CoreWebView2PermissionRequestedEventArgs args)
                {
                    args.State = CoreWebView2PermissionState.Deny;
                };
            core.DownloadStarting +=
                delegate(object sender, CoreWebView2DownloadStartingEventArgs args)
                {
                    args.Cancel = true;
                };
        }

        private async void OnWebMessageReceived(
            object sender,
            CoreWebView2WebMessageReceivedEventArgs eventArgs)
        {
            string id = null;
            try
            {
                Dictionary<string, object> request =
                    serializer.Deserialize<Dictionary<string, object>>(
                        eventArgs.WebMessageAsJson);
                id = GetString(request, "id");
                string action = GetString(request, "action");
                Dictionary<string, object> payload =
                    GetDictionary(request, "payload");
                if (String.IsNullOrWhiteSpace(id) ||
                    String.IsNullOrWhiteSpace(action))
                {
                    throw new InvalidOperationException(
                        "The web console request is incomplete.");
                }
                object data;
                if (String.Equals(
                    action,
                    "selectWasmArtifact",
                    StringComparison.Ordinal))
                {
                    data = SelectWasmArtifact();
                }
                else if (action == "selectWasmExample")
                {
                    selectedWasm = Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(configuration.Cli)), "examples", "hello.wasm");
                    data = new Dictionary<string, object> { { "path",selectedWasm } };
                }
                else if (action == "selectWorkloadAdmission")
                {
                    using (OpenFileDialog picker = new OpenFileDialog())
                    {
                        picker.Filter = "JSON (*.json)|*.json";
                        picker.CheckFileExists = true;
                        picker.Multiselect = false;
                        picker.RestoreDirectory = true;
                        if (picker.ShowDialog(this) == DialogResult.OK)
                        {
                            FileInfo file = new FileInfo(picker.FileName);
                            if (file.Length == 0 || file.Length > 1024 * 1024)
                                throw new InvalidOperationException("Deployment approval must be between 1 byte and 1 MiB.");
                            selectedWorkloadAdmission = file.FullName;
                            data = new Dictionary<string, object> { { "path", selectedWorkloadAdmission } };
                        }
                        else data = new Dictionary<string, object> { { "path", null } };
                    }
                }
                else if (action == "selectOciFolder")
                {
                    using (FolderBrowserDialog picker = new FolderBrowserDialog())
                    {
                        picker.ShowNewFolderButton = false;
                        if (picker.ShowDialog(this) == DialogResult.OK)
                        {
                            selectedOciFolder = Path.GetFullPath(picker.SelectedPath);
                            data = new Dictionary<string, object> { { "path", selectedOciFolder } };
                        }
                        else data = new Dictionary<string, object> { { "path", null } };
                    }
                }
                else
                {
                    data = await Task.Run(
                        delegate { return ExecuteAction(action, payload); });
                }
                PostResponse(id, true, data, null);
            }
            catch (Exception exception)
            {
                PostResponse(
                    id ?? "unknown",
                    false,
                    null,
                    exception.GetBaseException().Message);
            }
        }

        private object ExecuteAction(
            string action,
            Dictionary<string, object> payload)
        {
            switch (action)
            {
                case "bootstrap":
                    return Bootstrap();
                case "createImage":
                    return CreateImage(payload);
                case "inspectResource":
                case "removeResource":
                case "saveSecret":
                    return ResourceAccess(action, payload);
                case "validateManifest":
                    return ExecuteManifest(
                        GetPayloadString(payload, "manifest"),
                        false, GetPayloadString(payload, "workloadIrPath"));
                case "runManifest":
                    return ExecuteManifest(
                        GetPayloadString(payload, "manifest"),
                        true, GetPayloadString(payload, "workloadIrPath"));
                case "lifecycle":
                    return ExecuteLifecycle(payload);
                case "removeWorkload":
                    return RemoveWorkload(payload);
                case "inspectContainer":
                case "containerLogs":
                case "containerExec":
                    return ContainerAccess(action, payload);
                case "inspectWasm":
                    return ExecuteWasm(payload, false);
                case "wasmCheckpointExample":
                    return RunJson(new[] { "wasm", "checkpoint-example", "--json" }, 90000);
                case "runWasm":
                    return ExecuteWasm(payload, true);
                case "deleteWasmReceipt":
                    return DeleteWasmReceipt(payload);
                case "executeCli":
                    return ExecuteCli(payload);
                case "runDiagnostics":
                    return RunDiagnostics(payload);
                default:
                    throw new InvalidOperationException(
                        "Unsupported Sandbox console action: " + action);
            }
        }

        private object ResourceAccess(string action, Dictionary<string, object> payload)
        {
            string kind = GetPayloadString(payload, "kind");
            string name = GetPayloadString(payload, "name");
            if (kind != "images" && kind != "secrets")
                throw new InvalidOperationException("RESOURCE_OPERATION_UNSUPPORTED");
            if (kind == "images") {
                if (!Regex.IsMatch(name ?? "", "^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$") || name.Contains("://"))
                    throw new InvalidOperationException("IMAGE_REFERENCE_INVALID");
            } else AssertResourceName(name);
            if (action == "inspectResource")
                return RunJson(kind == "images" ? new[] { "image", "inspect", name, "--json" }
                    : new[] { "secret", "ls", "--json" }, 30000);
            if (action == "saveSecret") {
                if (kind != "secrets") throw new InvalidOperationException("RESOURCE_OPERATION_UNSUPPORTED");
                string value = GetPayloadString(payload, "value");
                if (String.IsNullOrEmpty(value) || Encoding.UTF8.GetByteCount(value) > 65536)
                    throw new InvalidOperationException("SECRET_VALUE_INVALID");
                CliResult saved = SandboxCli.Run(configuration, new[] { "secret", "set", name, "--stdin", "--json" }, 30000, value);
                // Never reflect stdin or subprocess output containing user secrets into the renderer.
                if (saved.ExitCode != 0 || saved.TimedOut) throw new InvalidOperationException("SECRET_SAVE_FAILED");
                return new Dictionary<string, object> { { "ok", true } };
            }
            if (GetPayloadString(payload, "confirmation") != name)
                throw new InvalidOperationException("RESOURCE_CONFIRMATION_REQUIRED");
            if (kind == "images") {
                CliResult inspection = SandboxCli.Run(configuration, new[] { "image", "inspect", name, "--json" }, 30000);
                EnsureSuccess(inspection);
                CliResult workloads = SandboxCli.Run(configuration, new[] { "ps", "--json" }, 30000);
                EnsureSuccess(workloads);
                // All digest matches are conservative: retain images referenced by stopped/failed containers too.
                foreach (Match digest in Regex.Matches(inspection.StandardOutput, "sha256:[a-f0-9]{64}"))
                    if (workloads.StandardOutput.Contains(digest.Value))
                        throw new InvalidOperationException("IMAGE_IN_USE");
                if (workloads.StandardOutput.Contains(name)) throw new InvalidOperationException("IMAGE_IN_USE");
            }
            CliResult removed = SandboxCli.Run(configuration, kind == "images"
                ? new[] { "image", "remove", name, "--json" }
                : new[] { "secret", "rm", name, "--json" }, 30000);
            EnsureSuccess(removed);
            return new Dictionary<string, object> { { "ok", true } };
        }

        private object CreateImage(Dictionary<string, object> payload)
        {
            string requestId = GetPayloadString(payload, "requestId");
            Guid parsed;
            if (GetPayloadString(payload, "schema") != "sandbox.console.image-create/v1" || !Guid.TryParse(requestId, out parsed))
                throw new InvalidOperationException("IMAGE_REQUEST_INVALID");
            string reference = GetPayloadString(payload, "reference");
            string method = GetPayloadString(payload, "method");
            if (!Regex.IsMatch(reference ?? "", "^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$") ||
                reference.Contains("://") || (reference.Contains("@") && !Regex.IsMatch(reference, "@sha256:[a-f0-9]{64}$")))
                throw new InvalidOperationException("IMAGE_REFERENCE_INVALID");
            if (method != "pull" && method != "import") throw new InvalidOperationException("IMAGE_METHOD_INVALID");
            string folder = GetPayloadString(payload, "folder");
            if (method == "import" && (String.IsNullOrEmpty(selectedOciFolder) ||
                !String.Equals(folder, selectedOciFolder, StringComparison.OrdinalIgnoreCase) ||
                !File.Exists(Path.Combine(folder, "oci-layout")) || !File.Exists(Path.Combine(folder, "index.json"))))
                throw new InvalidOperationException("OCI_LAYOUT_REQUIRED: Select a folder containing oci-layout and index.json.");
            // Serialize requests and cache successful retries. User content never enters a shell.
            lock (imageCreateLock)
            {
                string key = requestId + ":" + method + ":" + reference + ":" + (method == "import" ? folder : "");
                object cached;
                if (imageCreateResults.TryGetValue(key, out cached)) return cached;
                string[] arguments = method == "pull"
                    ? new[] { "image", "pull", reference, "--json" }
                    : new[] { "image", "import", folder, "--name", reference, "--json" };
                CliResult result = SandboxCli.Run(configuration, arguments, 150000);
                if (result.TimedOut) throw new InvalidOperationException("IMAGE_OPERATION_TIMEOUT: Refresh Images before retrying; the runtime may still be processing this image.");
                EnsureSuccess(result);
                CliResult verification = SandboxCli.Run(configuration, new[] { "image", "verify", reference, "--json" }, 30000);
                EnsureSuccess(verification);
                object response = new Dictionary<string, object> {
                    { "schema", "sandbox.console.image-result/v1" }, { "verified", true },
                    { "reference", reference }, { "requestId", requestId }
                };
                if (imageCreateResults.Count >= 32) imageCreateResults.Clear();
                imageCreateResults[key] = response;
                return response;
            }
        }

        private Dictionary<string, object> RunDiagnostics(Dictionary<string, object> payload)
        {
            // Structured UI action: never accept commands, paths or shell fragments.
            string kind = GetPayloadString(payload, "kind");
            if (kind != "audit" && kind != "conformance")
                throw new InvalidOperationException("AUDIT_INVALID_SCOPE");
            CliResult result = SandboxCli.Run(configuration,
                kind == "audit" ? new[] { "doctor", "--json" }
                    : new[] { "conformance", "runtime", "--json" }, 30000);
            return new Dictionary<string, object>
            {
                { "exitCode", result.ExitCode },
                { "standardOutput", result.StandardOutput ?? "" },
                { "timedOut", result.TimedOut }
            };
        }

        private Dictionary<string, object> ExecuteCli(
            Dictionary<string, object> payload)
        {
            string command = GetPayloadString(payload, "command");
            string[] arguments = ParseSandboxCommand(command);
            Stopwatch watch = Stopwatch.StartNew();
            CliResult result = SandboxCli.Run(
                configuration,
                arguments,
                300000);
            watch.Stop();
            return new Dictionary<string, object>
            {
                { "command", command.Trim() },
                { "exitCode", result.ExitCode },
                { "standardOutput", result.StandardOutput ?? "" },
                { "standardError", result.StandardError ?? "" },
                { "timedOut", result.TimedOut },
                { "durationMs", watch.ElapsedMilliseconds }
            };
        }

        private static string[] ParseSandboxCommand(string command)
        {
            if (String.IsNullOrWhiteSpace(command))
            {
                throw new InvalidOperationException(
                    "Enter a Sandbox CLI command, for example: sandbox ps");
            }
            if (command.Length > MaximumCliCommandCharacters)
            {
                throw new InvalidOperationException(
                    "The Sandbox CLI command exceeds the 8192 character limit.");
            }

            List<string> tokens = new List<string>();
            StringBuilder current = new StringBuilder();
            char quote = '\0';
            bool tokenStarted = false;
            for (int index = 0; index < command.Length; index++)
            {
                char character = command[index];
                if (character == '\0' || character == '\r' ||
                    character == '\n' ||
                    (Char.IsControl(character) && character != '\t'))
                {
                    throw new InvalidOperationException(
                        "Sandbox CLI commands must contain one text line.");
                }
                if (quote != '\0')
                {
                    if (character == quote)
                    {
                        quote = '\0';
                        tokenStarted = true;
                    }
                    else if (character == '\\' &&
                        index + 1 < command.Length &&
                        command[index + 1] == quote)
                    {
                        current.Append(quote);
                        index++;
                        tokenStarted = true;
                    }
                    else
                    {
                        current.Append(character);
                        tokenStarted = true;
                    }
                    continue;
                }
                if (character == '"' || character == '\'')
                {
                    quote = character;
                    tokenStarted = true;
                }
                else if (Char.IsWhiteSpace(character))
                {
                    AddCliToken(tokens, current, ref tokenStarted);
                }
                else
                {
                    current.Append(character);
                    tokenStarted = true;
                }
            }
            if (quote != '\0')
            {
                throw new InvalidOperationException(
                    "The Sandbox CLI command contains an unmatched quote.");
            }
            AddCliToken(tokens, current, ref tokenStarted);
            if (tokens.Count == 0 ||
                !String.Equals(tokens[0], "sandbox", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "Only first-party commands beginning with 'sandbox' are allowed.");
            }
            tokens.RemoveAt(0);
            if (tokens.Count > MaximumCliArguments)
            {
                throw new InvalidOperationException(
                    "The Sandbox CLI command contains too many arguments.");
            }
            string[] forbidden = new[] { "|", "||", "&&", ";", ">", "<", "2>" };
            foreach (string token in tokens)
            {
                if (token.Length > MaximumCliArgumentCharacters)
                {
                    throw new InvalidOperationException(
                        "A Sandbox CLI argument exceeds the 2048 character limit.");
                }
                foreach (string value in forbidden)
                {
                    if (String.Equals(token, value, StringComparison.Ordinal))
                    {
                        throw new InvalidOperationException(
                            "Shell pipes, chaining, and redirection are not available in the Sandbox CLI console.");
                    }
                }
            }
            return tokens.ToArray();
        }

        private static void AddCliToken(
            List<string> tokens,
            StringBuilder current,
            ref bool tokenStarted)
        {
            if (!tokenStarted) return;
            tokens.Add(current.ToString());
            current.Clear();
            tokenStarted = false;
        }

        private Dictionary<string, object> Bootstrap()
        {
            Dictionary<string, object> result =
                new Dictionary<string, object>();
            result["membership"] = RunJson(new[] { "management", "status", "--json" }, 10000);
            result["doctor"] = RunJson(
                new[] { "doctor", "--json" }, 30000);
            result["workloads"] = RunJson(
                new[] { "ps", "--json" }, 30000);
            result["images"] = RunJson(
                new[] { "image", "list", "--json" }, 30000);
            result["volumes"] = RunJson(new[] { "volume", "list", "--json" }, 15000);
            result["networks"] = RunJson(new[] { "network", "list", "--json" }, 15000);
            result["secrets"] = RunJson(
                new[] { "secret", "ls", "--json" }, 30000);
            result["wasmEvidence"] = RunJson(
                new[] { "wasm", "verify", "--json" }, 30000);
            return result;
        }

        private Dictionary<string, object> RunJson(
            IEnumerable<string> arguments,
            int timeoutMilliseconds)
        {
            CliResult result = SandboxCli.Run(
                configuration, arguments, timeoutMilliseconds);
            return new Dictionary<string, object>
            {
                { "ok", result.ExitCode == 0 },
                { "exitCode", result.ExitCode },
                { "data", result.StandardOutput ?? "" },
                {
                    "error",
                    String.IsNullOrWhiteSpace(result.StandardError)
                        ? null
                        : result.StandardError.Trim()
                }
            };
        }

        private Dictionary<string, object> ExecuteManifest(
            string manifest,
            bool run, string workloadIrPath)
        {
            bool hasAdmission = !String.IsNullOrWhiteSpace(workloadIrPath);
            if (run && !hasAdmission)
                throw new InvalidOperationException("Select and validate an approved deployment file before running.");
            if (hasAdmission)
            {
                if (!String.Equals(workloadIrPath, selectedWorkloadAdmission, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Choose the deployment approval using the file picker.");
                FileInfo approval = new FileInfo(workloadIrPath);
                if (!approval.Exists || approval.Length == 0 || approval.Length > 1024 * 1024)
                    throw new InvalidOperationException("The deployment approval is missing or exceeds 1 MiB.");
            }
            if (String.IsNullOrWhiteSpace(manifest))
            {
                throw new InvalidOperationException(
                    "A Sandbox manifest is required.");
            }
            if (Encoding.UTF8.GetByteCount(manifest) > MaximumManifestBytes ||
                manifest.IndexOf('\0') >= 0)
            {
                throw new InvalidOperationException(
                    "The Sandbox manifest exceeds the safe editor limit.");
            }

            string temporary = Path.Combine(
                Path.GetTempPath(),
                "sandbox-console-" + Guid.NewGuid().ToString("N") + ".yaml");
            try
            {
                File.WriteAllText(
                    temporary,
                    manifest,
                    new UTF8Encoding(false));
                List<string> validation = new List<string> { "workload", "validate", temporary, "--json" };
                if (hasAdmission) { validation.Add("--workload-ir"); validation.Add(workloadIrPath); }
                if (run) EnsureSuccess(SandboxCli.Run(configuration, validation.ToArray(), 30000));
                string[] arguments = run
                    ? new[] { "workload", "run", temporary, "--workload-ir", workloadIrPath, "--json" }
                    : validation.ToArray();
                CliResult result = SandboxCli.Run(
                    configuration,
                    arguments,
                    run ? 300000 : 30000);
                EnsureSuccess(result);
                return new Dictionary<string, object>
                {
                    {
                        "message",
                        run
                            ? "Sandbox workload started successfully."
                            : "Manifest is valid, normalized, and policy-safe."
                    },
                    { "result", result.StandardOutput ?? "" },
                    { "admissionChecked", hasAdmission }
                };
            }
            finally
            {
                try
                {
                    if (File.Exists(temporary)) File.Delete(temporary);
                }
                catch { }
            }
        }

        private Dictionary<string, object> ContainerAccess(string action, Dictionary<string, object> payload)
        {
            string name = GetPayloadString(payload, "name");
            AssertResourceName(name);
            if (action == "inspectContainer") return RunJson(new[] { "inspect", name, "--json" }, 30000);
            if (action == "containerLogs") return RunJson(new[] { "logs", name, "--tail", "100", "--json" }, 30000);
            string command = GetPayloadString(payload, "command");
            if (String.IsNullOrWhiteSpace(command) || command.Length > 4096 || command.IndexOf('\0') >= 0)
                throw new InvalidOperationException("CONTAINER_COMMAND_INVALID");
            // Explicit argv; shell text is evaluated inside the admitted container only.
            CliResult result = SandboxCli.Run(configuration,
                new[] { "exec", name, "--json", "--", "/bin/sh", "-lc", command }, 45000);
            return new Dictionary<string, object> {
                { "ok", result.ExitCode == 0 }, { "exitCode", result.ExitCode },
                { "data", result.StandardOutput ?? "" }, { "error", result.StandardError ?? "" },
                { "timedOut", result.TimedOut }
            };
        }

        private Dictionary<string, object> ExecuteLifecycle(
            Dictionary<string, object> payload)
        {
            string name = GetPayloadString(payload, "name");
            string operation = GetPayloadString(payload, "operation");
            AssertResourceName(name);
            if (operation != "start" && operation != "stop")
            {
                throw new InvalidOperationException(
                    "Only start and stop lifecycle actions are allowed.");
            }
            CliResult result = SandboxCli.Run(
                configuration,
                new[] {
                    "workload", operation, name, "--json"
                },
                60000);
            EnsureSuccess(result);
            return new Dictionary<string, object>
            {
                { "message", name + " " + operation + " completed." },
                { "result", result.StandardOutput ?? "" }
            };
        }

        private Dictionary<string, object> RemoveWorkload(
            Dictionary<string, object> payload)
        {
            string name = GetPayloadString(payload, "name");
            AssertResourceName(name);
            CliResult result = SandboxCli.Run(
                configuration,
                new[] {
                    "workload", "remove", name, "--force", "--json"
                },
                60000);
            EnsureSuccess(result);
            return new Dictionary<string, object>
            {
                { "message", name + " removed." },
                { "result", result.StandardOutput ?? "" }
            };
        }

        private Dictionary<string, object> SelectWasmArtifact()
        {
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Title = "Select a WebAssembly artifact";
                dialog.Filter = "WebAssembly artifacts (*.wasm)|*.wasm";
                dialog.CheckFileExists = true;
                dialog.CheckPathExists = true;
                dialog.Multiselect = false;
                dialog.RestoreDirectory = true;
                if (dialog.ShowDialog(this) != DialogResult.OK)
                {
                    return new Dictionary<string, object>
                    {
                        { "cancelled", true },
                        { "path", null }
                    };
                }
                return new Dictionary<string, object>
                {
                    { "cancelled", false },
                    { "path", selectedWasm = Path.GetFullPath(dialog.FileName) }
                };
            }
        }

        private Dictionary<string, object> ExecuteWasm(
            Dictionary<string, object> payload,
            bool run)
        {
            string artifactPath = GetPayloadString(payload, "artifactPath");
            string profile = GetPayloadString(payload, "profile");
            if (String.IsNullOrWhiteSpace(artifactPath) ||
                !Path.IsPathRooted(artifactPath))
            {
                throw new InvalidOperationException(
                    "An absolute local WASM artifact path is required.");
            }
            string fullPath = Path.GetFullPath(artifactPath);
            if (!String.Equals(fullPath, selectedWasm, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Select the local component first.");
            if (!String.Equals(
                    Path.GetExtension(fullPath),
                    ".wasm",
                    StringComparison.OrdinalIgnoreCase) ||
                !File.Exists(fullPath))
            {
                throw new InvalidOperationException(
                    "The selected WASM artifact does not exist or is not a .wasm file.");
            }
            FileInfo artifact = new FileInfo(fullPath);
            if (artifact.Length < 8 || artifact.Length > 256L * 1024L * 1024L)
            {
                throw new InvalidOperationException(
                    "The WASM artifact must be from 8 bytes through 256 MiB.");
            }
            if (profile != "ai-untrusted" && profile != "verified-function")
            {
                throw new InvalidOperationException(
                    "The WASM execution profile is not supported.");
            }

            CliResult result = SandboxCli.Run(
                configuration,
                run ? new[] { "wasm", "run", fullPath, "--profile", profile, "--expected-digest",
                    GetPayloadString(payload,"expectedDigest"), "--json" } :
                    new[] { "wasm", "inspect", fullPath, "--profile", profile, "--json" },
                run ? 300000 : 30000);
            EnsureSuccess(result);
            return new Dictionary<string, object>
            {
                {
                    "message",
                    run
                        ? "WASM execution completed and its signed receipt was retained."
                        : "WASM artifact admission is valid for the selected profile."
                },
                { "result", result.StandardOutput ?? "" }
            };
        }

        private Dictionary<string, object> DeleteWasmReceipt(
            Dictionary<string, object> payload)
        {
            string receiptId = GetPayloadString(payload, "receiptId");
            string receiptDigest = GetPayloadString(payload, "receiptDigest");
            Guid parsedReceiptId;
            if (
                String.IsNullOrWhiteSpace(receiptId) ||
                !receiptId.StartsWith("receipt:", StringComparison.Ordinal) ||
                !Guid.TryParseExact(
                    receiptId.Substring("receipt:".Length),
                    "D",
                    out parsedReceiptId) ||
                !SafeReceiptDigest.IsMatch(receiptDigest ?? ""))
            {
                throw new InvalidOperationException(
                    "A verified receipt ID and digest are required for deletion.");
            }

            CliResult result = SandboxCli.Run(
                configuration,
                new[] {
                    "wasm", "evidence", "remove-latest", receiptId,
                    "--receipt-digest", receiptDigest, "--json"
                },
                30000);
            EnsureSuccess(result);
            return new Dictionary<string, object>
            {
                {
                    "message",
                    "The latest WASM receipt was deleted and the remaining signature chain was verified."
                },
                { "result", result.StandardOutput ?? "" }
            };
        }

        private static void EnsureSuccess(CliResult result)
        {
            if (result.ExitCode == 0) return;
            string message = !String.IsNullOrWhiteSpace(result.StandardError)
                ? result.StandardError.Trim()
                : result.StandardOutput;
            if (String.IsNullOrWhiteSpace(message))
            {
                message = "Sandbox CLI exited with code " + result.ExitCode + ".";
            }
            throw new InvalidOperationException(message);
        }

        private static void AssertResourceName(string value)
        {
            if (String.IsNullOrWhiteSpace(value) ||
                !SafeResourceName.IsMatch(value))
            {
                throw new InvalidOperationException(
                    "The Sandbox resource name is invalid.");
            }
        }

        private void PostResponse(
            string id,
            bool ok,
            object data,
            string error)
        {
            if (IsDisposed || webView == null ||
                webView.CoreWebView2 == null) return;
            Dictionary<string, object> response =
                new Dictionary<string, object>
                {
                    { "id", id },
                    { "ok", ok },
                    { "data", data },
                    { "error", error }
                };
            string json = serializer.Serialize(response);
            if (InvokeRequired)
            {
                BeginInvoke((Action)delegate
                {
                    if (!IsDisposed &&
                        webView != null &&
                        webView.CoreWebView2 != null)
                    {
                        webView.CoreWebView2.PostWebMessageAsJson(json);
                    }
                });
            }
            else
            {
                webView.CoreWebView2.PostWebMessageAsJson(json);
            }
        }

        private void ShowInitializationError(Exception exception)
        {
            if (loadingLabel == null) return;
            loadingLabel.Text =
                "Sandbox Execution Runtime Console could not start.\r\n\r\n" +
                exception.GetBaseException().Message +
                "\r\n\r\nRepair the Microsoft Edge WebView2 Runtime and retry.";
            loadingLabel.ForeColor = Color.FromArgb(194, 59, 83);
        }

        private static string GetPayloadString(
            Dictionary<string, object> payload,
            string key)
        {
            object value;
            return payload != null &&
                payload.TryGetValue(key, out value) &&
                value != null
                ? Convert.ToString(value)
                : null;
        }

        private static string GetString(
            Dictionary<string, object> values,
            string key)
        {
            object value;
            return values != null &&
                values.TryGetValue(key, out value) &&
                value != null
                ? Convert.ToString(value)
                : null;
        }

        private static Dictionary<string, object> GetDictionary(
            Dictionary<string, object> values,
            string key)
        {
            object value;
            if (values != null &&
                values.TryGetValue(key, out value) &&
                value is Dictionary<string, object>)
            {
                return (Dictionary<string, object>)value;
            }
            return new Dictionary<string, object>();
        }
    }
}
