using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace BatchTcping
{
    internal sealed class DnsZone
    {
        public string Id;
        public string Name;

        public override string ToString()
        {
            return Name;
        }
    }

    /// <summary>调用自建 CF DNS 管理 Worker（地址在“服务器”栏填写，默认占位，实际地址保存在本地 DnsConfig.ini）的最小客户端。</summary>
    internal static class DnsClient
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();

        static DnsClient()
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            }
            catch { }
            try { ServicePointManager.Expect100Continue = false; } catch { }
        }

        public static string Send(string method, string url, string token, string body)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = method;
            req.Timeout = 30000;
            req.ReadWriteTimeout = 30000;
            req.KeepAlive = false;
            req.UserAgent = "BatchTcping/1.2";
            req.Headers.Add("Authorization", "Bearer " + token);

            if (body != null)
            {
                byte[] data = Encoding.UTF8.GetBytes(body);
                req.ContentType = "application/json";
                req.ContentLength = data.Length;
                using (Stream s = req.GetRequestStream())
                {
                    s.Write(data, 0, data.Length);
                }
            }

            try
            {
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (StreamReader reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    return reader.ReadToEnd();
                }
            }
            catch (WebException ex)
            {
                HttpWebResponse errorResponse = ex.Response as HttpWebResponse;
                if (errorResponse != null)
                {
                    using (StreamReader reader = new StreamReader(errorResponse.GetResponseStream(), Encoding.UTF8))
                    {
                        string content = reader.ReadToEnd();
                        if (!string.IsNullOrEmpty(content)) return content;
                    }
                }
                throw;
            }
        }

        public static Dictionary<string, object> ParseObject(string json)
        {
            if (string.IsNullOrEmpty(json)) return null;
            return Json.DeserializeObject(json) as Dictionary<string, object>;
        }

        public static object[] Array(Dictionary<string, object> obj, string key)
        {
            if (obj == null) return new object[0];
            object value;
            if (!obj.TryGetValue(key, out value)) return new object[0];
            object[] arr = value as object[];
            return arr ?? new object[0];
        }

        public static string Str(Dictionary<string, object> obj, string key)
        {
            if (obj == null) return "";
            object value;
            if (!obj.TryGetValue(key, out value) || value == null) return "";
            return Convert.ToString(value, CultureInfo.InvariantCulture);
        }

        public static bool Bool(Dictionary<string, object> obj, string key)
        {
            if (obj == null) return false;
            object value;
            if (!obj.TryGetValue(key, out value) || value == null) return false;
            if (value is bool) return (bool)value;
            bool parsed;
            return bool.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), out parsed) && parsed;
        }

        public static bool IsSuccess(Dictionary<string, object> obj)
        {
            return obj != null && Bool(obj, "success");
        }

        public static string ErrorsText(Dictionary<string, object> obj)
        {
            if (obj == null) return "无响应";

            List<string> parts = new List<string>();
            foreach (object item in Array(obj, "errors"))
            {
                Dictionary<string, object> err = item as Dictionary<string, object>;
                if (err == null) continue;
                string message = Str(err, "message");
                string code = Str(err, "code");
                if (message.Length == 0) continue;
                parts.Add(code.Length > 0 ? message + "（" + code + "）" : message);
            }

            string joined = string.Join("；", parts.ToArray());
            if (joined.Length > 0) return joined;

            string raw = Str(obj, "message");
            return raw.Length > 0 ? raw : "未知错误";
        }

        public static List<DnsZone> ListZones(string baseUrl, string token, out string error)
        {
            error = null;
            List<DnsZone> zones = new List<DnsZone>();
            Dictionary<string, object> root = ParseObject(Send("GET", TrimSlash(baseUrl) + "/api/zones", token, null));
            if (!IsSuccess(root))
            {
                error = ErrorsText(root);
                return zones;
            }

            foreach (object item in Array(root, "result"))
            {
                Dictionary<string, object> zone = item as Dictionary<string, object>;
                if (zone == null) continue;
                DnsZone info = new DnsZone();
                info.Id = Str(zone, "id");
                info.Name = Str(zone, "name");
                if (info.Id.Length > 0 && info.Name.Length > 0) zones.Add(info);
            }
            zones.Sort(delegate(DnsZone a, DnsZone b) { return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase); });
            return zones;
        }

        public static List<Dictionary<string, object>> ListRecords(string baseUrl, string token, string zoneId, out string error)
        {
            error = null;
            List<Dictionary<string, object>> records = new List<Dictionary<string, object>>();
            Dictionary<string, object> root = ParseObject(
                Send("GET", TrimSlash(baseUrl) + "/api/dns?zoneId=" + Uri.EscapeDataString(zoneId), token, null));
            if (!IsSuccess(root))
            {
                error = ErrorsText(root);
                return records;
            }

            foreach (object item in Array(root, "result"))
            {
                Dictionary<string, object> rec = item as Dictionary<string, object>;
                if (rec != null) records.Add(rec);
            }
            return records;
        }

        public static string CreateRecord(string baseUrl, string token, string zoneId, string type, string name,
            string content, int ttl, bool proxied)
        {
            Dictionary<string, object> record = new Dictionary<string, object>();
            record["type"] = type;
            record["name"] = name;
            record["content"] = content;
            record["ttl"] = ttl;
            record["proxied"] = proxied;

            Dictionary<string, object> payload = new Dictionary<string, object>();
            payload["zoneId"] = zoneId;
            payload["record"] = record;

            string body = Json.Serialize(payload);
            Dictionary<string, object> root = ParseObject(Send("POST", TrimSlash(baseUrl) + "/api/dns/create", token, body));
            if (IsSuccess(root)) return null;
            return ErrorsText(root);
        }

        public static string DeleteRecord(string baseUrl, string token, string zoneId, string recordId)
        {
            Dictionary<string, object> payload = new Dictionary<string, object>();
            payload["zoneId"] = zoneId;
            payload["recordId"] = recordId;
            string body = Json.Serialize(payload);
            Dictionary<string, object> root = ParseObject(Send("POST", TrimSlash(baseUrl) + "/api/dns/delete", token, body));
            if (IsSuccess(root)) return null;
            return ErrorsText(root);
        }

        private static string TrimSlash(string url)
        {
            if (url == null) return "";
            url = url.Trim();
            while (url.EndsWith("/", StringComparison.Ordinal)) url = url.Substring(0, url.Length - 1);
            return url;
        }
    }

    /// <summary>快速新增 DNS 记录对话框（对接自建 Worker）。</summary>
    internal sealed class DnsForm : Form
    {
        private readonly string _configPath;
        private readonly Func<int, string> _filler;

        private TextBox _token;
        private TextBox _baseUrl;
        private ComboBox _zone;
        private TextBox _name;
        private ComboBox _type;
        private ComboBox _ttl;
        private CheckBox _proxied;
        private CheckBox _deleteSame;
        private TextBox _ips;
        private TextBox _log;
        private Button _btnLoadZones;
        private Button _btnAdd;
        private Button _btnClose;
        private Label _lblState;

        private bool _busy;

        public DnsForm(string configPath, string initialIps, Func<int, string> filler)
        {
            _configPath = configPath;
            _filler = filler;
            BuildUi();
            LoadConfig();
            _ips.Text = initialIps ?? "";
        }

        private void BuildUi()
        {
            Text = "快速添加 DNS 记录";
            Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Regular, GraphicsUnit.Point);
            AutoScaleMode = AutoScaleMode.Font;
            ClientSize = new Size(700, 620);
            MinimumSize = new Size(700, 620);
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch { }

            int x = 12;

            Label tokenLabel = MakeLabel("API Token", x, 14);
            Controls.Add(tokenLabel);
            _token = new TextBox();
            _token.Location = new Point(100, 11);
            _token.Width = 470;
            _token.UseSystemPasswordChar = true;
            Controls.Add(_token);

            Button showToken = MakeSmallButton("显示", 584, 10, 60);
            showToken.Click += delegate { _token.UseSystemPasswordChar = !_token.UseSystemPasswordChar; };
            Controls.Add(showToken);

            Label baseLabel = MakeLabel("服务器", x, 46);
            Controls.Add(baseLabel);
            _baseUrl = new TextBox();
            _baseUrl.Location = new Point(100, 43);
            _baseUrl.Width = 340;
            _baseUrl.Text = "https://dns.example.com";
            Controls.Add(_baseUrl);

            _btnLoadZones = MakeSmallButton("读取域名", 450, 42, 100);
            _btnLoadZones.Click += delegate { LoadZones(); };
            Controls.Add(_btnLoadZones);

            Label zoneLabel = MakeLabel("域名", x, 78);
            Controls.Add(zoneLabel);
            _zone = new ComboBox();
            _zone.Location = new Point(100, 75);
            _zone.Width = 340;
            _zone.DropDownStyle = ComboBoxStyle.DropDownList;
            Controls.Add(_zone);

            Label nameLabel = MakeLabel("记录名称", x, 110);
            Controls.Add(nameLabel);
            _name = new TextBox();
            _name.Location = new Point(100, 107);
            _name.Width = 180;
            _name.Text = "cdn";
            Controls.Add(_name);

            Label nameHint = new Label();
            nameHint.Text = "只填前缀，例如 cdn → cdn.域名";
            nameHint.AutoSize = true;
            nameHint.Location = new Point(288, 111);
            nameHint.ForeColor = Color.FromArgb(120, 120, 120);
            Controls.Add(nameHint);

            Label typeLabel = MakeLabel("类型", x, 142);
            Controls.Add(typeLabel);
            _type = new ComboBox();
            _type.Location = new Point(100, 139);
            _type.Width = 70;
            _type.DropDownStyle = ComboBoxStyle.DropDownList;
            _type.Items.AddRange(new object[] { "A", "AAAA" });
            _type.SelectedIndex = 0;
            Controls.Add(_type);

            Label ttlLabel = MakeLabel("TTL", 182, 142);
            Controls.Add(ttlLabel);
            _ttl = new ComboBox();
            _ttl.Location = new Point(222, 139);
            _ttl.Width = 90;
            _ttl.DropDownStyle = ComboBoxStyle.DropDownList;
            _ttl.Items.AddRange(new object[] { "自动", "60", "120", "300", "600" });
            _ttl.SelectedIndex = 0;
            Controls.Add(_ttl);

            _proxied = new CheckBox();
            _proxied.Text = "开启 CDN 代理（小黄花）";
            _proxied.AutoSize = true;
            _proxied.Location = new Point(330, 141);
            Controls.Add(_proxied);

            _deleteSame = new CheckBox();
            _deleteSame.Text = "添加前先删除同名记录";
            _deleteSame.AutoSize = true;
            _deleteSame.Location = new Point(510, 141);
            Controls.Add(_deleteSame);

            GroupBox ipGroup = new GroupBox();
            ipGroup.Text = "要添加的 IP（每行一个，自动去重）";
            ipGroup.Location = new Point(12, 170);
            ipGroup.Size = new Size(676, 246);
            ipGroup.ForeColor = Color.FromArgb(60, 60, 60);
            Controls.Add(ipGroup);

            _ips = new TextBox();
            _ips.Multiline = true;
            _ips.ScrollBars = ScrollBars.Vertical;
            _ips.WordWrap = false;
            _ips.Location = new Point(10, 22);
            _ips.Size = new Size(520, 212);
            _ips.Font = new Font("Consolas", 10F);
            ipGroup.Controls.Add(_ips);

            Button fromLeft = MakeSmallButton("左侧列表", 542, 22, 120);
            fromLeft.Click += delegate { Fill(0); };
            ipGroup.Controls.Add(fromLeft);

            Button fromOk = MakeSmallButton("TCPing 成功", 542, 58, 120);
            fromOk.Click += delegate { Fill(1); };
            ipGroup.Controls.Add(fromOk);

            Button fromFast = MakeSmallButton("测速最快", 542, 94, 120);
            fromFast.Click += delegate { Fill(2); };
            ipGroup.Controls.Add(fromFast);

            Button clearIps = MakeSmallButton("清空", 542, 130, 120);
            clearIps.Click += delegate { _ips.Clear(); };
            ipGroup.Controls.Add(clearIps);

            Label ipHint = new Label();
            ipHint.Text = "会忽略 # 注释与重复 IP";
            ipHint.AutoSize = false;
            ipHint.Size = new Size(120, 40);
            ipHint.Location = new Point(542, 166);
            ipHint.ForeColor = Color.FromArgb(120, 120, 120);
            ipGroup.Controls.Add(ipHint);

            _btnAdd = new Button();
            _btnAdd.Text = "开始添加";
            _btnAdd.Location = new Point(12, 424);
            _btnAdd.Size = new Size(160, 34);
            _btnAdd.FlatStyle = FlatStyle.Flat;
            _btnAdd.BackColor = Color.FromArgb(0, 120, 212);
            _btnAdd.ForeColor = Color.White;
            _btnAdd.UseVisualStyleBackColor = false;
            _btnAdd.FlatAppearance.BorderSize = 0;
            _btnAdd.Click += delegate { StartAdd(); };
            Controls.Add(_btnAdd);

            _btnClose = new Button();
            _btnClose.Text = "关闭";
            _btnClose.Location = new Point(588, 424);
            _btnClose.Size = new Size(100, 34);
            _btnClose.FlatStyle = FlatStyle.Flat;
            _btnClose.UseVisualStyleBackColor = false;
            _btnClose.BackColor = Color.FromArgb(252, 252, 252);
            _btnClose.FlatAppearance.BorderColor = Color.FromArgb(190, 195, 205);
            _btnClose.Click += delegate { Close(); };
            Controls.Add(_btnClose);

            _lblState = new Label();
            _lblState.Text = "先读取域名，再选择域名和记录名称";
            _lblState.AutoSize = false;
            _lblState.Size = new Size(420, 30);
            _lblState.Location = new Point(184, 430);
            _lblState.ForeColor = Color.FromArgb(100, 100, 100);
            Controls.Add(_lblState);

            _log = new TextBox();
            _log.Multiline = true;
            _log.ReadOnly = true;
            _log.ScrollBars = ScrollBars.Vertical;
            _log.Location = new Point(12, 466);
            _log.Size = new Size(676, 140);
            _log.BackColor = Color.FromArgb(250, 250, 250);
            _log.Font = new Font("Consolas", 9F);
            Controls.Add(_log);
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            if (_token.Text.Trim().Length > 0 && _zone.Items.Count == 0)
                LoadZones();
            else
                _token.Focus();
        }

        private static Label MakeLabel(string text, int x, int y)
        {
            Label l = new Label();
            l.Text = text;
            l.AutoSize = true;
            l.Location = new Point(x, y);
            l.ForeColor = Color.FromArgb(70, 70, 70);
            return l;
        }

        private static Button MakeSmallButton(string text, int x, int y, int width)
        {
            Button b = new Button();
            b.Text = text;
            b.Location = new Point(x, y);
            b.Size = new Size(width, 28);
            b.FlatStyle = FlatStyle.Flat;
            b.UseVisualStyleBackColor = false;
            b.BackColor = Color.FromArgb(252, 252, 252);
            b.ForeColor = Color.FromArgb(40, 40, 40);
            b.FlatAppearance.BorderColor = Color.FromArgb(190, 195, 205);
            b.Cursor = Cursors.Hand;
            return b;
        }

        private void Fill(int kind)
        {
            if (_filler == null) return;
            string text = _filler(kind);
            if (string.IsNullOrWhiteSpace(text))
            {
                _lblState.Text = kind == 0 ? "左侧列表是空的" : "还没有结果，请先 TCPing 或测速";
                return;
            }
            _ips.Text = text;
            _lblState.Text = "已填入：共 " + CountLines(text) + " 行";
        }

        private static int CountLines(string text)
        {
            int n = 0;
            foreach (string line in text.Replace("\r\n", "\n").Split('\n'))
            {
                if (line.Trim().Length > 0) n++;
            }
            return n;
        }

        private void LoadConfig()
        {
            try
            {
                if (!File.Exists(_configPath)) return;
                foreach (string line in File.ReadAllLines(_configPath))
                {
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = line.Substring(0, eq).Trim().ToLowerInvariant();
                    string value = line.Substring(eq + 1).Trim();
                    switch (key)
                    {
                        case "base": if (value.Length > 0) _baseUrl.Text = value; break;
                        case "name": if (value.Length > 0) _name.Text = value; break;
                        case "ttl":
                            {
                                int idx = _ttl.Items.IndexOf(value);
                                if (idx >= 0) _ttl.SelectedIndex = idx;
                                break;
                            }
                        case "proxied": _proxied.Checked = (value == "1"); break;
                        case "deletesame": _deleteSame.Checked = (value == "1"); break;
                        case "token":
                            {
                                string plain = Unprotect(value);
                                if (plain.Length > 0) _token.Text = plain;
                                break;
                            }
                    }
                }
            }
            catch { }
        }

        private void SaveConfig()
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("base=" + _baseUrl.Text.Trim());
                sb.AppendLine("name=" + _name.Text.Trim());
                sb.AppendLine("ttl=" + Convert.ToString(_ttl.SelectedItem == null ? "自动" : _ttl.SelectedItem, CultureInfo.InvariantCulture));
                sb.AppendLine("proxied=" + (_proxied.Checked ? "1" : "0"));
                sb.AppendLine("deletesame=" + (_deleteSame.Checked ? "1" : "0"));
                sb.AppendLine("token=" + Protect(_token.Text.Trim()));
                File.WriteAllText(_configPath, sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }

        private static string Protect(string plain)
        {
            if (string.IsNullOrEmpty(plain)) return "";
            try
            {
                byte[] data = Encoding.UTF8.GetBytes(plain);
                byte[] enc = ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);
                return Convert.ToBase64String(enc);
            }
            catch
            {
                return "";
            }
        }

        private static string Unprotect(string encoded)
        {
            if (string.IsNullOrEmpty(encoded)) return "";
            try
            {
                byte[] data = Convert.FromBase64String(encoded);
                byte[] dec = ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(dec);
            }
            catch
            {
                return "";
            }
        }

        private void SetBusy(bool busy)
        {
            _busy = busy;
            _btnAdd.Enabled = !busy;
            _btnLoadZones.Enabled = !busy;
            _btnClose.Enabled = !busy;
            _token.Enabled = !busy;
            _baseUrl.Enabled = !busy;
            _zone.Enabled = !busy;
            _name.Enabled = !busy;
            _type.Enabled = !busy;
            _ttl.Enabled = !busy;
        }

        private void Log(string text)
        {
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action(delegate { Log(text); })); }
                catch { }
                return;
            }
            _log.AppendText(text + "\r\n");
        }

        private void LoadZones()
        {
            string token = _token.Text.Trim();
            string baseUrl = _baseUrl.Text.Trim();
            if (token.Length == 0)
            {
                MessageBox.Show(this, "请先填写 Cloudflare API Token。", "快速添加 DNS", MessageBoxButtons.OK, MessageBoxIcon.Information);
                _token.Focus();
                return;
            }

            SetBusy(true);
            _lblState.Text = "正在读取域名列表…";
            Log("→ 读取域名列表 " + baseUrl);
            Task.Run(delegate
            {
                string error;
                List<DnsZone> zones = null;
                try
                {
                    zones = DnsClient.ListZones(baseUrl, token, out error);
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                }

                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        SetBusy(false);
                        if (zones == null)
                        {
                            _lblState.Text = "读取失败";
                            Log("✗ " + error);
                            return;
                        }

                        string keep = _zone.SelectedItem == null ? "" : _zone.SelectedItem.ToString();
                        _zone.Items.Clear();
                        foreach (DnsZone z in zones) _zone.Items.Add(z);
                        if (_zone.Items.Count > 0)
                        {
                            int idx = 0;
                            for (int i = 0; i < _zone.Items.Count; i++)
                            {
                                if (_zone.Items[i].ToString() == keep) { idx = i; break; }
                            }
                            _zone.SelectedIndex = idx;
                        }

                        _lblState.Text = zones.Count > 0 ? "已读取 " + zones.Count + " 个域名" : "读取失败";
                        Log(zones.Count > 0 ? "✓ 已读取 " + zones.Count + " 个域名" : "✗ " + error);
                        SaveConfig();
                    }));
                }
                catch { }
            });
        }

        private static bool IsIpLike(string text)
        {
            IPAddress ip;
            return IPAddress.TryParse(text, out ip);
        }

        private void StartAdd()
        {
            if (_busy) return;

            string token = _token.Text.Trim();
            string baseUrl = _baseUrl.Text.Trim();
            DnsZone zone = _zone.SelectedItem as DnsZone;
            string name = _name.Text.Trim();
            string type = Convert.ToString(_type.SelectedItem, CultureInfo.InvariantCulture);
            int ttl = _ttl.SelectedIndex <= 0 ? 1 : int.Parse(Convert.ToString(_ttl.SelectedItem, CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
            bool proxied = _proxied.Checked;
            bool deleteSame = _deleteSame.Checked;

            if (token.Length == 0) { Info("请先填写 Cloudflare API Token。"); _token.Focus(); return; }
            if (baseUrl.Length == 0) { Info("请填写 Worker 地址。"); _baseUrl.Focus(); return; }
            if (zone == null) { Info("请先点“读取域名”，再选择要添加记录的域名。"); return; }
            if (name.Length == 0) { Info("请填写记录名称，例如 cdn。"); _name.Focus(); return; }

            string fullName = name;
            if (name != "@" && !name.EndsWith("." + zone.Name, StringComparison.OrdinalIgnoreCase) && name != zone.Name)
                fullName = name + "." + zone.Name;

            List<string> ips = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in _ips.Text.Replace("\r\n", "\n").Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                if (line.StartsWith("#") || line.StartsWith("//")) continue;
                int cut = line.IndexOfAny(new char[] { ' ', '\t', ',', '，', ':', '/' });
                if (cut > 0 && line.IndexOf(':') != cut) line = line.Substring(0, cut);
                if (!IsIpLike(line))
                {
                    Log("跳过非 IP：" + raw.Trim());
                    continue;
                }
                if (seen.Add(line)) ips.Add(line);
            }

            if (ips.Count == 0)
            {
                Info("没有可添加的 IP，请粘贴或从左侧/结果填入。");
                _ips.Focus();
                return;
            }

            SetBusy(true);
            _lblState.Text = "正在添加…";
            SaveConfig();
            Log(string.Format(CultureInfo.CurrentCulture,
                "→ {0} {1}（{2} 个 IP，TTL {3}，代理 {4}{5}）",
                fullName, type, ips.Count, ttl == 1 ? "自动" : ttl.ToString(CultureInfo.InvariantCulture),
                proxied ? "开" : "关", deleteSame ? "，先删同名" : ""));

            Task.Run(delegate
            {
                int ok = 0;
                int fail = 0;

                try
                {
                    if (deleteSame)
                    {
                        string listError;
                        List<Dictionary<string, object>> records = DnsClient.ListRecords(baseUrl, token, zone.Id, out listError);
                        if (listError != null)
                        {
                            Log("✗ 读取现有记录失败：" + listError);
                        }
                        else
                        {
                            int removed = 0;
                            foreach (Dictionary<string, object> rec in records)
                            {
                                string recName = DnsClient.Str(rec, "name");
                                string recType = DnsClient.Str(rec, "type");
                                if (!string.Equals(recName, fullName, StringComparison.OrdinalIgnoreCase)) continue;
                                if (!string.Equals(recType, type, StringComparison.OrdinalIgnoreCase)) continue;

                                string id = DnsClient.Str(rec, "id");
                                string delError = DnsClient.DeleteRecord(baseUrl, token, zone.Id, id);
                                if (delError == null)
                                {
                                    removed++;
                                    Log("  - 已删除同名 " + recName + " → " + DnsClient.Str(rec, "content"));
                                }
                                else
                                {
                                    Log("  ✗ 删除失败 " + recName + "：" + delError);
                                }
                            }
                            Log("共删除 " + removed + " 条同名记录");
                        }
                    }

                    foreach (string ip in ips)
                    {
                        string error;
                        try
                        {
                            error = DnsClient.CreateRecord(baseUrl, token, zone.Id, type, fullName, ip, ttl, proxied);
                        }
                        catch (Exception ex)
                        {
                            error = ex.Message;
                        }

                        if (error == null)
                        {
                            ok++;
                            Log("✓ " + fullName + " → " + ip);
                        }
                        else
                        {
                            fail++;
                            Log("✗ " + fullName + " → " + ip + "：" + error);
                        }
                    }
                }
                catch (Exception ex)
                {
                    Log("✗ 中断：" + ex.Message);
                }

                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        SetBusy(false);
                        _lblState.Text = string.Format(CultureInfo.CurrentCulture, "完成：成功 {0}，失败 {1}", ok, fail);
                        Log(string.Format(CultureInfo.CurrentCulture, "—— 完成：成功 {0}，失败 {1} ——", ok, fail));
                    }));
                }
                catch { }
            });
        }

        private void Info(string text)
        {
            MessageBox.Show(this, text, "快速添加 DNS", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (_busy)
            {
                e.Cancel = true;
                _lblState.Text = "正在处理，请稍候…";
                return;
            }
            SaveConfig();
            base.OnFormClosing(e);
        }
    }
}
