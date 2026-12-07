using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace BatchTcping
{
    internal static class AppInfo
    {
        // 发布新版本时改这里，并同步更新根目录 version.json 里的 version
        public const string Version = "1.2.0";

        // 默认更新地址：GitHub Release 的 version.json 资产（用 latest 自动指向最新版本）。
        // 用 github.com 主站而不是 raw.githubusercontent.com，避免后者在某些网络被重置。
        // 也可以在 BatchTcping.ini 里用 updateurl=... 覆盖，无需重新编译。
        public const string UpdateConfigUrl = "https://github.com/cpddli/BatchTcping/releases/latest/download/version.json";
    }

    internal sealed class UpdateInfo
    {
        public string Version = "";
        public string Url = "";
        public string Notes = "";
    }

    internal static class Updater
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();

        static Updater()
        {
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; }
            catch { }
        }

        public static bool IsNewer(string remoteVersion, string currentVersion)
        {
            return CompareVersions(remoteVersion, currentVersion) > 0;
        }

        private static int CompareVersions(string a, string b)
        {
            int[] av = ParseVersion(a);
            int[] bv = ParseVersion(b);
            int len = Math.Max(av.Length, bv.Length);
            for (int i = 0; i < len; i++)
            {
                int x = i < av.Length ? av[i] : 0;
                int y = i < bv.Length ? bv[i] : 0;
                if (x != y) return x < y ? -1 : 1;
            }
            return 0;
        }

        private static int[] ParseVersion(string v)
        {
            if (string.IsNullOrEmpty(v)) return new int[0];
            v = v.Trim().TrimStart('v', 'V');
            string[] parts = v.Split('.');
            int[] result = new int[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                int n;
                if (!int.TryParse(parts[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out n)) n = 0;
                result[i] = n;
            }
            return result;
        }

        public static UpdateInfo FetchUpdateInfo(string url, out string error)
        {
            error = null;
            UpdateInfo info = new UpdateInfo();
            try
            {
                string body;
                using (WebClient wc = new WebClient())
                {
                    wc.Encoding = Encoding.UTF8;
                    wc.Headers.Add(HttpRequestHeader.UserAgent, "BatchTcping-Updater/" + AppInfo.Version);
                    body = wc.DownloadString(url);
                }
                if (string.IsNullOrEmpty(body)) { error = "服务器返回空内容"; return info; }

                Dictionary<string, object> root = Json.DeserializeObject(body) as Dictionary<string, object>;
                if (root == null) { error = "返回内容不是有效 JSON"; return info; }

                object v;
                if (root.TryGetValue("version", out v) && v != null) info.Version = Convert.ToString(v, CultureInfo.InvariantCulture).Trim();
                object u;
                if (root.TryGetValue("url", out u) && u != null) info.Url = Convert.ToString(u, CultureInfo.InvariantCulture).Trim();
                object n;
                if (root.TryGetValue("notes", out n) && n != null) info.Notes = Convert.ToString(n, CultureInfo.InvariantCulture).Trim();

                if (info.Version.Length == 0) error = "version.json 缺少 version 字段";
                else if (info.Url.Length == 0) error = "version.json 缺少 url 字段";
                return info;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return info;
            }
        }

        public static string DownloadToTemp(string url, IProgress<string> progress, CancellationToken token, out string error)
        {
            error = null;
            string appDir = Application.StartupPath;
            string exeName = Path.GetFileName(Application.ExecutablePath);
            string tmp = Path.Combine(appDir, exeName + ".new");
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Timeout = 60000;
                req.ReadWriteTimeout = 60000;
                req.KeepAlive = false;
                req.UserAgent = "BatchTcping-Updater/" + AppInfo.Version;

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (Stream remote = resp.GetResponseStream())
                using (FileStream local = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    long total = resp.ContentLength;
                    byte[] buffer = new byte[65536];
                    long downloaded = 0;
                    int n;
                    while ((n = remote.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        if (token.IsCancellationRequested) { throw new OperationCanceledException("已取消"); }
                        local.Write(buffer, 0, n);
                        downloaded += n;
                        if (progress != null)
                        {
                            string text = total > 0
                                ? string.Format(CultureInfo.CurrentCulture, "下载中 {0:0.0} / {1:0.0} MB", downloaded / 1048576.0, total / 1048576.0)
                                : string.Format(CultureInfo.CurrentCulture, "下载中 {0:0.0} MB", downloaded / 1048576.0);
                            progress.Report(text);
                        }
                    }
                }

                if (new FileInfo(tmp).Length < 4096)
                {
                    error = "下载的文件过小，可能不是有效的程序";
                    try { File.Delete(tmp); } catch { }
                    return null;
                }
                return tmp;
            }
            catch (Exception ex)
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                error = ex.Message;
                return null;
            }
        }

        /// <summary>写一个纯 ASCII 的更新脚本，把新文件替换到旧文件并重启程序。</summary>
        public static void ApplyUpdate(string newExePath, string currentExePath)
        {
            string dir = Path.GetDirectoryName(currentExePath);
            string script = Path.Combine(dir, "update_" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".cmd");

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("@echo off");
            sb.AppendLine("setlocal");
            sb.AppendLine("set \"NEW=%~1\"");
            sb.AppendLine("set \"OLD=%~2\"");
            sb.AppendLine("set \"NAME=%~nx2\"");
            sb.AppendLine("title Updating BatchTcping");
            sb.AppendLine(":waitloop");
            sb.AppendLine("tasklist /FI \"IMAGENAME eq %NAME%\" 2>nul | find /I \"%NAME%\" >nul");
            sb.AppendLine("if not errorlevel 1 (");
            sb.AppendLine("  ping 127.0.0.1 -n 2 >nul");
            sb.AppendLine("  goto waitloop");
            sb.AppendLine(")");
            sb.AppendLine("if exist \"%OLD%.bak\" del /f /q \"%OLD%.bak\"");
            sb.AppendLine("ren \"%OLD%\" \"%NAME%.bak\"");
            sb.AppendLine("move /y \"%NEW%\" \"%OLD%\" >nul");
            sb.AppendLine("del /f /q \"%OLD%.bak\"");
            sb.AppendLine("powershell -NoProfile -ExecutionPolicy Bypass -Command \"Unblock-File -Path '%OLD%'\" >nul 2>&1");
            sb.AppendLine("start \"\" \"%OLD%\"");
            sb.AppendLine("del /f /q \"%~f0\"");
            sb.AppendLine("endlocal");

            // 纯 ASCII 内容，编码不影响
            File.WriteAllText(script, sb.ToString(), Encoding.ASCII);

            System.Diagnostics.ProcessStartInfo psi = new System.Diagnostics.ProcessStartInfo();
            psi.FileName = "cmd.exe";
            psi.Arguments = "/c \"\"" + script + "\" \"" + newExePath + "\" \"" + currentExePath + "\"\"";
            psi.WorkingDirectory = dir;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden;
            System.Diagnostics.Process.Start(psi);
        }
    }
}
