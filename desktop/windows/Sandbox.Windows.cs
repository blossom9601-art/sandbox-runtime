using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: AssemblyTitle("Sandbox Runtime")]
[assembly: AssemblyDescription("Native Windows management app for Sandbox")]
[assembly: AssemblyCompany("Stackliner")]
[assembly: AssemblyProduct("Sandbox Runtime")]
[assembly: AssemblyCopyright("Copyright (c) Stackliner")]
[assembly: AssemblyVersion("1.22.4.0")]
[assembly: AssemblyFileVersion("1.22.4.0")]

namespace Sandbox.WindowsApp
{
    internal sealed class AppConfiguration
    {
        public string Root { get; private set; }
        public string Node { get; private set; }
        public string Cli { get; private set; }

        private AppConfiguration() { }

        public static AppConfiguration Load()
        {
            string executableRoot = Path.GetDirectoryName(
                Assembly.GetExecutingAssembly().Location);
            Dictionary<string, string> values =
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string configurationPath = Path.Combine(
                executableRoot, "Sandbox.Windows.config");
            if (File.Exists(configurationPath))
            {
                foreach (string rawLine in File.ReadAllLines(configurationPath))
                {
                    string line = rawLine.Trim();
                    if (line.Length == 0 || line.StartsWith("#")) continue;
                    int separator = line.IndexOf('=');
                    if (separator <= 0) continue;
                    values[line.Substring(0, separator).Trim()] =
                        line.Substring(separator + 1).Trim();
                }
            }

            string root = GetValue(values, "Root", null);
            if (String.IsNullOrWhiteSpace(root))
            {
                root = FindProjectRoot(executableRoot);
            }
            root = Path.GetFullPath(root);

            string bundledNode = Path.Combine(root, "runtime", "node", "node.exe");
            string node = GetValue(values, "Node",
                File.Exists(bundledNode) ? bundledNode : "node.exe");
            string cli = GetValue(values, "Cli",
                Path.Combine(root, "bin", "sandbox.js"));

            return new AppConfiguration
            {
                Root = root,
                Node = ResolveConfiguredPath(root, node),
                Cli = ResolveConfiguredPath(root, cli)
            };
        }

        private static string GetValue(
            Dictionary<string, string> values, string key, string fallback)
        {
            string value;
            return values.TryGetValue(key, out value) ? value : fallback;
        }

        private static string ResolveConfiguredPath(string root, string value)
        {
            if (String.IsNullOrWhiteSpace(value)) return value;
            if (value.IndexOf(Path.DirectorySeparatorChar) < 0 &&
                value.IndexOf(Path.AltDirectorySeparatorChar) < 0)
            {
                return value;
            }
            return Path.IsPathRooted(value)
                ? Path.GetFullPath(value)
                : Path.GetFullPath(Path.Combine(root, value));
        }

        private static string FindProjectRoot(string start)
        {
            DirectoryInfo current = new DirectoryInfo(start);
            while (current != null)
            {
                if (File.Exists(Path.Combine(current.FullName, "package.json")) &&
                    File.Exists(Path.Combine(current.FullName, "bin", "sandbox.js")))
                {
                    return current.FullName;
                }
                current = current.Parent;
            }
            return start;
        }
    }

    internal sealed class CliResult
    {
        public int ExitCode { get; set; }
        public string StandardOutput { get; set; }
        public string StandardError { get; set; }
        public bool TimedOut { get; set; }

        public string BestOutput
        {
            get
            {
                if (!String.IsNullOrWhiteSpace(StandardOutput))
                    return StandardOutput.Trim();
                return (StandardError ?? String.Empty).Trim();
            }
        }
    }

    internal static class SandboxCli
    {
        private const int MaximumCapturedCharacters = 1024 * 1024;

        public static CliResult Run(
            AppConfiguration configuration,
            IEnumerable<string> arguments,
            int timeoutMilliseconds)
        {
            return Run(configuration, arguments, timeoutMilliseconds, null);
        }

        public static CliResult Run(
            AppConfiguration configuration,
            IEnumerable<string> arguments,
            int timeoutMilliseconds,
            string standardInput)
        {
            if (!File.Exists(configuration.Cli))
            {
                return new CliResult
                {
                    ExitCode = 2,
                    StandardError = "Sandbox CLI not found: " + configuration.Cli
                };
            }

            ProcessStartInfo start = new ProcessStartInfo();
            start.FileName = configuration.Node;
            start.Arguments = Quote(configuration.Cli) + " " +
                String.Join(" ", arguments.Select(Quote).ToArray());
            start.WorkingDirectory = configuration.Root;
            start.UseShellExecute = false;
            start.CreateNoWindow = true;
            start.WindowStyle = ProcessWindowStyle.Hidden;
            start.RedirectStandardInput = standardInput != null;
            start.RedirectStandardOutput = true;
            start.StandardOutputEncoding = Encoding.UTF8;
            start.StandardErrorEncoding = Encoding.UTF8;
            start.RedirectStandardError = true;

            StringBuilder output = new StringBuilder();
            StringBuilder error = new StringBuilder();
            using (Process process = new Process())
            {
                process.StartInfo = start;
                process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs args)
                {
                    AppendBoundedLine(output, args.Data);
                };
                process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs args)
                {
                    AppendBoundedLine(error, args.Data);
                };
                try
                {
                    process.Start();
                    if (standardInput != null)
                    {
                        process.StandardInput.Write(standardInput);
                        process.StandardInput.Close();
                    }
                    process.BeginOutputReadLine();
                    process.BeginErrorReadLine();
                    if (!process.WaitForExit(timeoutMilliseconds))
                    {
                        try { process.Kill(); } catch { }
                        return new CliResult
                        {
                            ExitCode = 124,
                            StandardOutput = output.ToString(),
                            StandardError = "Sandbox command timed out.",
                            TimedOut = true
                        };
                    }
                    process.WaitForExit();
                    return new CliResult
                    {
                        ExitCode = process.ExitCode,
                        StandardOutput = output.ToString(),
                        StandardError = error.ToString()
                    };
                }
                catch (Exception exception)
                {
                    return new CliResult
                    {
                        ExitCode = 3,
                        StandardOutput = output.ToString(),
                        StandardError = exception.Message
                    };
                }
            }
        }

        private static string Quote(string value)
        {
            if (String.IsNullOrEmpty(value)) return "\"\"";
            if (!value.Any(character =>
                Char.IsWhiteSpace(character) || character == '"'))
            {
                return value;
            }
            StringBuilder quoted = new StringBuilder();
            quoted.Append('"');
            int backslashes = 0;
            foreach (char character in value)
            {
                if (character == '\\')
                {
                    backslashes++;
                    continue;
                }
                if (character == '"')
                {
                    quoted.Append('\\', backslashes * 2 + 1);
                    quoted.Append('"');
                    backslashes = 0;
                    continue;
                }
                if (backslashes > 0)
                {
                    quoted.Append('\\', backslashes);
                    backslashes = 0;
                }
                quoted.Append(character);
            }
            if (backslashes > 0)
            {
                quoted.Append('\\', backslashes * 2);
            }
            quoted.Append('"');
            return quoted.ToString();
        }

        private static void AppendBoundedLine(
            StringBuilder builder,
            string line)
        {
            if (line == null || builder.Length >= MaximumCapturedCharacters)
                return;
            int remaining = MaximumCapturedCharacters - builder.Length;
            if (line.Length + Environment.NewLine.Length <= remaining)
            {
                builder.AppendLine(line);
                return;
            }
            if (remaining > 0)
                builder.Append(line.Substring(0, Math.Min(line.Length, remaining)));
        }
    }

    internal static class Program
    {
        private const string MutexName =
            "Local\\SandboxRuntime.Community.Source.Windows.v1";

        [STAThread]
        private static int Main(string[] args)
        {
            Environment.SetEnvironmentVariable("SANDBOX_HOME", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SandboxRuntimeSourceCommunity", "state"));
            AppConfiguration configuration = AppConfiguration.Load();
            if (args.Length >= 2 &&
                String.Equals(args[0], "--check", StringComparison.OrdinalIgnoreCase))
            {
                return WriteCheck(configuration, args[1]);
            }

            bool created;
            using (Mutex mutex = new Mutex(true, MutexName, out created))
            {
                if (!created)
                {
                    MessageBox.Show(
                        "Sandbox Runtime is already running.",
                        "Sandbox Runtime",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                    return 0;
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new WebConsoleWindow(configuration));
            }
            return 0;
        }

        private static int WriteCheck(
            AppConfiguration configuration, string outputPath)
        {
            try
            {
                Dictionary<string, object> report =
                    new Dictionary<string, object>();
                report["product"] = "Sandbox Runtime";
                report["version"] = "1.22.4";
                report["features"] = new[] {
                    "enterprise-web-console",
                    "sandbox-native-containers",
                    "wasmtime-runtime",
                    "oci-content-store",
                    "verified-execution-receipts"
                };
                report["root"] = configuration.Root;
                report["rootExists"] = Directory.Exists(configuration.Root);
                report["cli"] = configuration.Cli;
                report["cliExists"] = File.Exists(configuration.Cli);
                report["node"] = configuration.Node;
                report["nodeExists"] = File.Exists(configuration.Node);

                string directory = Path.GetDirectoryName(
                    Path.GetFullPath(outputPath));
                if (!String.IsNullOrWhiteSpace(directory))
                    Directory.CreateDirectory(directory);
                File.WriteAllText(
                    outputPath,
                    new JavaScriptSerializer().Serialize(report),
                    new UTF8Encoding(false));
                return (bool)report["rootExists"] &&
                    (bool)report["cliExists"] ? 0 : 2;
            }
            catch
            {
                return 1;
            }
        }
    }
}
