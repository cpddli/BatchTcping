using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace BatchTcping
{
    internal sealed class HostSpec
    {
        public string Host;
        public int Port;
        public int Index;
        public string Source;   // 由哪个域名解析出来的（输入本身就是 IP 时为空）
        public string SniHost;  // TLS 握手用的 SNI（域名解析出来的 IP 用原域名）

        public string DisplayName
        {
            get
            {
                if (string.IsNullOrEmpty(Source)) return Host;
                return Host + "  (" + Source + ")";
            }
        }
    }

    internal sealed class CheckResult
    {
        public HostSpec Spec;
        public int Index;
        public int Sent;
        public int Ok;
        public double Min = -1;
        public double Max;
        public double Sum;
        public double Last = -1;
        public string LastError = "";
        public bool SpeedAttempted;
        public double Mbps = -1;
        public long SpeedBytes;
        public double SpeedSeconds;
        public string SpeedError = "";
        public string SpeedNote = "";
        public int SpeedAttempts;
        public double SpeedTtfbMs;

        public bool SpeedOk
        {
            get { return Mbps >= 0; }
        }

        public double Avg
        {
            get { return Ok > 0 ? Sum / Ok : -1; }
        }

        public double Loss
        {
            get { return Sent > 0 ? (Sent - Ok) * 100.0 / Sent : 0; }
        }

        public bool AnyOk
        {
            get { return Ok > 0; }
        }
    }

    internal static class HostParser
    {
        private static readonly Regex NameRx = new Regex(
            @"^[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)+$",
            RegexOptions.Compiled);

        private static readonly Regex SplitRx = new Regex(@"[\s,;|，；、]+", RegexOptions.Compiled);
        private static readonly Regex DigitsRx = new Regex(@"^\d{1,5}$", RegexOptions.Compiled);
        private static readonly char[] TrimChars = new char[] { '"', '\'', '`' };

        public static List<HostSpec> Parse(string text, int defaultPort)
        {
            List<HostSpec> result = new List<HostSpec>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (text == null) return result;

            string normalized = text.Replace("\r\n", "\n").Replace('\r', '\n');
            string[] lines = normalized.Split('\n');

            foreach (string rawLine in lines)
            {
                string line = rawLine.Trim().Trim(TrimChars);
                if (line.Length == 0) continue;
                if (line.StartsWith("#") || line.StartsWith("//")) continue;

                string[] tokens = SplitRx.Split(line);
                string host = null;
                int? port = null;
                int hostIndex = -1;

                for (int i = 0; i < tokens.Length; i++)
                {
                    string token = tokens[i].Trim().Trim(TrimChars);
                    if (token.Length == 0) continue;
                    string h;
                    int? p;
                    if (TryHostToken(token, out h, out p))
                    {
                        host = h;
                        port = p;
                        hostIndex = i;
                        break;
                    }
                }

                if (host == null) continue;

                if (!port.HasValue && hostIndex + 1 < tokens.Length)
                {
                    string next = tokens[hostIndex + 1].Trim().Trim(TrimChars);
                    if (DigitsRx.IsMatch(next))
                    {
                        int pv;
                        if (int.TryParse(next, NumberStyles.Integer, CultureInfo.InvariantCulture, out pv) && pv >= 1 && pv <= 65535)
                            port = pv;
                    }
                }

                int realPort = port.HasValue ? port.Value : defaultPort;
                string key = host.ToLowerInvariant() + ":" + realPort.ToString(CultureInfo.InvariantCulture);
                if (seen.Add(key))
                {
                    HostSpec spec = new HostSpec();
                    spec.Host = host;
                    spec.Port = realPort;
                    spec.Index = result.Count + 1;
                    result.Add(spec);
                }
            }
            return result;
        }

        private static bool TryHostToken(string token, out string host, out int? port)
        {
            host = null;
            port = null;
            if (token.Length == 0) return false;

            int scheme = token.IndexOf("://", StringComparison.Ordinal);
            if (scheme >= 0)
            {
                token = token.Substring(scheme + 3);
                int slash = token.IndexOf('/');
                if (slash >= 0) token = token.Substring(0, slash);
                if (token.Length == 0) return false;
            }

            if (token[0] == '[')
            {
                int end = token.IndexOf(']');
                if (end > 0)
                {
                    string inner = token.Substring(1, end - 1);
                    IPAddress ip;
                    if (IPAddress.TryParse(inner, out ip))
                    {
                        host = ip.ToString();
                        if (end + 1 < token.Length && token[end + 1] == ':')
                        {
                            int pv;
                            if (int.TryParse(token.Substring(end + 2), NumberStyles.Integer, CultureInfo.InvariantCulture, out pv) && pv >= 1 && pv <= 65535)
                                port = pv;
                        }
                        return true;
                    }
                }
                return false;
            }

            IPAddress addr;
            if (IPAddress.TryParse(token, out addr))
            {
                host = addr.ToString();
                return true;
            }

            int colon = token.LastIndexOf(':');
            if (colon > 0 && colon == token.IndexOf(':') && colon < token.Length - 1)
            {
                string h = token.Substring(0, colon);
                string ps = token.Substring(colon + 1);
                int pv;
                if (int.TryParse(ps, NumberStyles.Integer, CultureInfo.InvariantCulture, out pv) && pv >= 1 && pv <= 65535 && IsName(h))
                {
                    host = h;
                    port = pv;
                    return true;
                }
            }

            if (IsName(token))
            {
                host = token;
                return true;
            }
            return false;
        }

        private static bool IsName(string s)
        {
            if (s.Length == 0 || s.Length > 253) return false;
            if (s.EndsWith(".", StringComparison.Ordinal)) s = s.Substring(0, s.Length - 1);
            if (string.Equals(s, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
            return NameRx.IsMatch(s);
        }

        public static bool IsIpLiteral(string s)
        {
            IPAddress ip;
            return !string.IsNullOrEmpty(s) && IPAddress.TryParse(s, out ip);
        }
    }

    /// <summary>把域名展开成它解析出来的所有 IP，逐个测试。</summary>
    internal enum ResolveMode
    {
        All = 0,
        V4 = 1,
        V6 = 2
    }

    internal static class NetUtil
    {
        /// <summary>按 IP 字面量创建对应地址族的 TcpClient，避免 v6 走错栈。</summary>
        public static TcpClient CreateClient(string host, out Task connectTask, int port)
        {
            IPAddress address;
            if (IPAddress.TryParse(host, out address))
            {
                TcpClient client = new TcpClient(address.AddressFamily);
                client.NoDelay = true;
                connectTask = client.ConnectAsync(address, port);
                return client;
            }

            TcpClient plain = new TcpClient();
            plain.NoDelay = true;
            connectTask = plain.ConnectAsync(host, port);
            return plain;
        }

        public static bool IsV6(string host)
        {
            IPAddress address;
            return IPAddress.TryParse(host, out address) &&
                address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        }
    }

    internal static class Resolver
    {
        private static readonly string[] DohProviders = new string[]
        {
            "https://doh.pub/dns-query?name={0}&type={1}",
            "https://dns.alidns.com/resolve?name={0}&type={1}",
            "https://dns.google/resolve?name={0}&type={1}",
            "https://cloudflare-dns.com/dns-query?name={0}&type={1}"
        };

        private static readonly Dictionary<string, List<string>> NsCache =
            new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, List<IPAddress>> NsAddressCache =
            new Dictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);
        private static readonly object CacheLock = new object();

        private static readonly System.Web.Script.Serialization.JavaScriptSerializer Json =
            new System.Web.Script.Serialization.JavaScriptSerializer();

        static Resolver()
        {
            // .NET 4.x 默认可能只开 TLS 1.0，DoH 必须显式启用 TLS 1.2
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; }
            catch { }
        }

        public static bool NeedsResolve(List<HostSpec> hosts)
        {
            foreach (HostSpec spec in hosts)
            {
                if (!HostParser.IsIpLiteral(spec.Host)) return true;
            }
            return false;
        }

        /// <summary>
        /// 优先用 DoH 拿记录（本地 DNS 可能被代理/运营商改写），失败再退回系统 DNS。
        /// 同时直接向权威 DNS 服务器要完整 RRset：递归 DoH 面对大响应可能只返回前几十条，
        /// 权威服务器的 TCP 响应才包含该域名的全部 IP。
        /// </summary>
        private static List<IPAddress> ResolveAddresses(string host, int timeoutMs, ResolveMode mode, out string source)
        {
            source = "";
            List<IPAddress> list = new List<IPAddress>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> usedSources = new List<string>();

            if (mode == ResolveMode.All || mode == ResolveMode.V4)
                ResolveFamily(host, DnsRecordTypes.A, timeoutMs, list, seen, usedSources);
            if (mode == ResolveMode.All || mode == ResolveMode.V6)
                ResolveFamily(host, DnsRecordTypes.AAAA, timeoutMs, list, seen, usedSources);

            if (list.Count > 0)
            {
                source = string.Join("+", usedSources.ToArray());
                return list;
            }

            source = "系统 DNS";
            try
            {
                foreach (IPAddress address in Dns.GetHostAddresses(host))
                {
                    IPAddress ip = address;
                    if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && ip.IsIPv4MappedToIPv6)
                        ip = ip.MapToIPv4();
                    if (mode == ResolveMode.V4 && ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                    if (mode == ResolveMode.V6 && ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) continue;
                    if (seen.Add(ip.ToString())) list.Add(ip);
                }
            }
            catch { }
            return list;
        }

        /// <summary>解析一个地址族（A 或 AAAA）：递归 DoH + 权威 DNS TCP，两边结果取并集。</summary>
        private static void ResolveFamily(string host, int type, int timeoutMs, List<IPAddress> list,
            HashSet<string> seen, List<string> usedSources)
        {
            List<IPAddress> auth = new List<IPAddress>();
            string authSource = "";
            try { auth = QueryAuthoritative(host, type, timeoutMs, ref authSource); }
            catch { }

            // 权威结果已经是完整 RRset；递归 DoH 只用来补充不同线路/地域的额外记录，
            // 因此给第一个 DoH 提供商一个很短的超时即可，失败或 502 都不再拖慢解析。
            List<IPAddress> doh = new List<IPAddress>();
            string dohSource = "";
            try
            {
                if (auth.Count > 0)
                    doh = QueryDohLimited(host, type, Math.Min(timeoutMs, 1200), ref dohSource, 1);
                else
                    doh = QueryDoh(host, type, timeoutMs, ref dohSource);
            }
            catch { }

            if (auth.Count > 0)
            {
                int before = list.Count;
                Merge(list, seen, auth);
                if (list.Count > before && !usedSources.Contains(authSource)) usedSources.Add(authSource);
            }
            if (doh.Count > 0)
            {
                int before = list.Count;
                Merge(list, seen, doh);
                // 权威结果已经完整时不再把递归 DoH 写进来源；权威失败时才标注 DoH 来源。
                if (list.Count > before && !usedSources.Contains(dohSource)) usedSources.Add(dohSource);
            }
        }

        private static void Merge(List<IPAddress> target, HashSet<string> seen, List<IPAddress> add)
        {
            foreach (IPAddress ip in add)
            {
                if (seen.Add(ip.ToString())) target.Add(ip);
            }
        }

        private static List<IPAddress> QueryDoh(string host, int type, int timeoutMs, ref string source)
        {
            return QueryDohLimited(host, type, timeoutMs, ref source, DohProviders.Length);
        }

        private static List<IPAddress> QueryDohLimited(string host, int type, int timeoutMs, ref string source, int maxProviders)
        {
            List<IPAddress> list = new List<IPAddress>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int providerIndex = 0; providerIndex < DohProviders.Length && providerIndex < maxProviders; providerIndex++)
            {
                string template = DohProviders[providerIndex];
                try
                {
                    string providerHost;
                    string body = DohRequest(template, host, type, timeoutMs, out providerHost);
                    if (string.IsNullOrEmpty(body)) continue;

                    Dictionary<string, object> root = Json.DeserializeObject(body) as Dictionary<string, object>;
                    if (root == null) continue;
                    int status = GetDohStatus(root);

                    object[] answers = null;
                    object answerValue;
                    if (root.TryGetValue("Answer", out answerValue)) answers = answerValue as object[];
                    if (answers != null)
                    {
                        foreach (object item in answers)
                        {
                            Dictionary<string, object> entry = item as Dictionary<string, object>;
                            if (entry == null) continue;

                            object t;
                            if (!entry.TryGetValue("type", out t) || t == null) continue;
                            int recordType;
                            if (!int.TryParse(Convert.ToString(t, CultureInfo.InvariantCulture), out recordType)) continue;
                            if (recordType != type) continue;

                            object d;
                            if (!entry.TryGetValue("data", out d) || d == null) continue;

                            IPAddress ip;
                            if (IPAddress.TryParse(Convert.ToString(d, CultureInfo.InvariantCulture), out ip) && seen.Add(ip.ToString()))
                                list.Add(ip);
                        }
                    }

                    if (list.Count > 0)
                    {
                        source = providerHost;
                        return list;
                    }
                    // NOERROR/NODATA 或 NXDOMAIN 已经是明确答复，不必再等后面可能超时的 DoH。
                    if (status == 0 || status == 3) return list;
                }
                catch { }
            }

            return list;
        }

        private static string DohRequest(string template, string host, int type, int timeoutMs, out string providerHost)
        {
            string url = string.Format(CultureInfo.InvariantCulture, template,
                Uri.EscapeDataString(host), type.ToString(CultureInfo.InvariantCulture));
            providerHost = new Uri(url).Host;

            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.KeepAlive = false;
            req.UserAgent = "BatchTcping/" + AppInfo.Version;
            req.Accept = "application/dns-json";

            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (StreamReader reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
            {
                return reader.ReadToEnd();
            }
        }

        private static int GetDohStatus(Dictionary<string, object> root)
        {
            object value;
            if (root.TryGetValue("Status", out value) && value != null)
            {
                int status;
                if (int.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), out status)) return status;
            }
            return -1;
        }

        /// <summary>用递归 DoH 查询 NS 等名称类记录（只取 Answer 里指定类型的条目）。</summary>
        private static List<string> QueryDohNames(string host, int type, int timeoutMs, ref string source)
        {
            List<string> list = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string template in DohProviders)
            {
                try
                {
                    string providerHost;
                    string body = DohRequest(template, host, type, timeoutMs, out providerHost);
                    if (string.IsNullOrEmpty(body)) continue;

                    Dictionary<string, object> root = Json.DeserializeObject(body) as Dictionary<string, object>;
                    if (root == null) continue;
                    int status = GetDohStatus(root);

                    object[] answers = null;
                    object answerValue;
                    if (root.TryGetValue("Answer", out answerValue)) answers = answerValue as object[];
                    if (answers != null)
                    {
                        foreach (object item in answers)
                        {
                            Dictionary<string, object> entry = item as Dictionary<string, object>;
                            if (entry == null) continue;

                            object t;
                            if (!entry.TryGetValue("type", out t) || t == null) continue;
                            int recordType;
                            if (!int.TryParse(Convert.ToString(t, CultureInfo.InvariantCulture), out recordType)) continue;
                            if (recordType != type) continue;

                            object d;
                            if (!entry.TryGetValue("data", out d) || d == null) continue;
                            string name = Convert.ToString(d, CultureInfo.InvariantCulture).Trim().TrimEnd('.');
                            if (name.Length > 0 && seen.Add(name)) list.Add(name);
                        }
                    }

                    if (list.Count > 0)
                    {
                        source = providerHost;
                        return list;
                    }
                    if (status == 0 || status == 3) return list;
                }
                catch { }
            }

            return list;
        }

        /// <summary>
        /// 从主机名往上找到所在区域的权威 NS 列表。
        /// 例如 cdn.example.com → 先查 cdn.example.com 的 NS（没有），再查 example.com 的 NS（命中）。
        /// </summary>
        private static List<string> GetAuthoritativeNameservers(string host, int timeoutMs)
        {
            string name = (host ?? "").Trim().TrimEnd('.');
            while (!string.IsNullOrEmpty(name))
            {
                string key = name.ToLowerInvariant();
                lock (CacheLock)
                {
                    List<string> cached;
                    if (NsCache.TryGetValue(key, out cached)) return new List<string>(cached);
                }

                List<string> ns = null;
                try
                {
                    string provider = "";
                    ns = QueryDohNames(name, DnsRecordTypes.NS, timeoutMs, ref provider);
                }
                catch { }

                if (ns != null && ns.Count > 0)
                {
                    lock (CacheLock) { NsCache[key] = new List<string>(ns); }
                    return ns;
                }

                int dot = name.IndexOf('.');
                if (dot < 0) break;
                name = name.Substring(dot + 1);
            }
            return new List<string>();
        }

        /// <summary>解析权威 NS 主机名本身对应的 IP（优先 IPv4，避免本机没有 v6 出口时卡住）。</summary>
        private static List<IPAddress> ResolveNameserverAddresses(string nsName, int timeoutMs)
        {
            string key = (nsName ?? "").ToLowerInvariant();
            lock (CacheLock)
            {
                List<IPAddress> cached;
                if (NsAddressCache.TryGetValue(key, out cached)) return new List<IPAddress>(cached);
            }

            List<IPAddress> found = new List<IPAddress>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                string source = "";
                foreach (IPAddress ip in QueryDoh(nsName, DnsRecordTypes.A, timeoutMs, ref source))
                    if (seen.Add(ip.ToString())) found.Add(ip);
                foreach (IPAddress ip in QueryDoh(nsName, DnsRecordTypes.AAAA, timeoutMs, ref source))
                    if (seen.Add(ip.ToString())) found.Add(ip);
            }
            catch { }

            if (found.Count == 0)
            {
                try
                {
                    foreach (IPAddress raw in Dns.GetHostAddresses(nsName))
                    {
                        IPAddress ip = raw;
                        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && ip.IsIPv4MappedToIPv6)
                            ip = ip.MapToIPv4();
                        if (seen.Add(ip.ToString())) found.Add(ip);
                    }
                }
                catch { }
            }

            List<IPAddress> ordered = new List<IPAddress>();
            foreach (IPAddress ip in found)
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) ordered.Add(ip);
            foreach (IPAddress ip in found)
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6) ordered.Add(ip);

            if (ordered.Count > 0)
            {
                lock (CacheLock) { NsAddressCache[key] = new List<IPAddress>(ordered); }
            }
            return ordered;
        }

        private sealed class AuthReply
        {
            public DnsWireMessage Message;
            public string NsName;
        }

        /// <summary>
        /// 直接向权威 DNS 服务器查询（TCP），拿到该地址族的完整记录；
        /// 支持 CNAME 链（同区域一次返回，跨区域逐跳跟进）。任何一步失败都返回空列表，
        /// 由调用方继续使用递归 DoH / 系统 DNS 的结果。
        /// 同一区域的多台 NS、多个任播 IP 并行查询，谁先返回有效答复就用谁，避免个别 IP 不通时干等超时。
        /// </summary>
        private static List<IPAddress> QueryAuthoritative(string host, int type, int timeoutMs, ref string source)
        {
            List<IPAddress> result = new List<IPAddress>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string current = (host ?? "").Trim().TrimEnd('.');

            for (int hop = 0; hop < 8 && current.Length > 0; hop++)
            {
                List<string> nsNames = GetAuthoritativeNameservers(current, timeoutMs);
                if (nsNames.Count == 0) break;

                bool gotAuthAnswer = false;
                string nextTarget = null;
                string queryName = current;
                int attemptTimeout = Math.Min(timeoutMs, 3000);
                if (attemptTimeout < 500) attemptTimeout = timeoutMs;

                List<Task<AuthReply>> pending = new List<Task<AuthReply>>();
                foreach (string nsName in nsNames)
                {
                    List<IPAddress> nsIps = ResolveNameserverAddresses(nsName, timeoutMs);
                    foreach (IPAddress candidateIp in nsIps)
                    {
                        IPAddress nsIp = candidateIp;
                        string nsNameCopy = nsName;
                        pending.Add(Task.Factory.StartNew<AuthReply>(delegate
                        {
                            try
                            {
                                AuthReply reply = new AuthReply();
                                reply.Message = DnsWireClient.QueryTcp(nsIp, queryName, type, attemptTimeout);
                                reply.NsName = nsNameCopy;
                                return reply;
                            }
                            catch { return null; }
                        }, TaskCreationOptions.LongRunning));
                    }
                }

                while (pending.Count > 0)
                {
                    Task<AuthReply> finished = Task.WhenAny(pending).Result;
                    pending.Remove(finished);
                    AuthReply reply = null;
                    try { reply = finished.Result; }
                    catch { }
                    if (reply == null || reply.Message == null) continue;

                    DnsWireMessage msg = reply.Message;
                    if (msg.Truncated || msg.RCode != 0 || !msg.Authoritative) continue;
                    gotAuthAnswer = true;

                    Dictionary<string, string> cnameMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (DnsWireRecord rec in msg.Answers)
                    {
                        if (rec.Type == DnsRecordTypes.CNAME && !string.IsNullOrEmpty(rec.Target))
                            cnameMap[rec.Name] = rec.Target;
                    }

                    List<string> chain = new List<string>();
                    HashSet<string> chainSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    string cursor = queryName;
                    while (!string.IsNullOrEmpty(cursor) && chainSeen.Add(cursor))
                    {
                        chain.Add(cursor);
                        string target;
                        if (!cnameMap.TryGetValue(cursor, out target)) break;
                        cursor = target;
                    }
                    string canonical = chain[chain.Count - 1];

                    foreach (DnsWireRecord rec in msg.Answers)
                    {
                        if (rec.Type != type || rec.Address == null) continue;
                        bool inChain = false;
                        foreach (string nameInChain in chain)
                        {
                            if (string.Equals(nameInChain, rec.Name, StringComparison.OrdinalIgnoreCase))
                            {
                                inChain = true;
                                break;
                            }
                        }
                        if (!inChain) continue;

                        IPAddress ip = rec.Address;
                        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && ip.IsIPv4MappedToIPv6)
                            ip = ip.MapToIPv4();
                        if (type == DnsRecordTypes.A && ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                        if (type == DnsRecordTypes.AAAA && ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) continue;
                        if (seen.Add(ip.ToString())) result.Add(ip);
                    }

                    if (result.Count > 0)
                    {
                        source = "权威 DNS " + reply.NsName + "(TCP)";
                        return result;
                    }

                    if (!string.Equals(canonical, queryName, StringComparison.OrdinalIgnoreCase))
                    {
                        nextTarget = canonical;
                        break;
                    }

                    // 权威服务器明确答复 NOERROR 但没有该类型记录：NODATA。
                    return result;
                }

                if (!gotAuthAnswer) break;
                if (nextTarget != null)
                {
                    current = nextTarget;
                    continue;
                }
                break;
            }
            return result;
        }

        public static List<HostSpec> Expand(List<HostSpec> hosts, int timeoutMs, ResolveMode mode, List<string> notes)
        {
            List<HostSpec> result = new List<HostSpec>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (HostSpec spec in hosts)
            {
                if (HostParser.IsIpLiteral(spec.Host))
                {
                    spec.Source = null;
                    spec.SniHost = null;
                    Add(result, seen, spec);
                    continue;
                }

                List<IPAddress> addresses = null;
                string error = null;
                string source = "";
                try
                {
                    addresses = ResolveAddresses(spec.Host, timeoutMs, mode, out source);
                }
                catch (Exception ex)
                {
                    AggregateException agg = ex as AggregateException;
                    error = agg != null && agg.InnerException != null ? agg.InnerException.Message : ex.Message;
                }

                if (addresses == null || addresses.Count == 0)
                {
                    if (notes != null)
                        notes.Add("✗ " + spec.Host + " 解析失败" + (error != null ? "：" + error :
                            (mode == ResolveMode.V6 ? "（没有 AAAA 记录）" : mode == ResolveMode.V4 ? "（没有 A 记录）" : "（没有 A/AAAA 记录）")));
                    spec.Source = null;
                    spec.SniHost = null;
                    Add(result, seen, spec);
                    continue;
                }

                int added = 0;
                List<string> ips = new List<string>();
                foreach (IPAddress address in addresses)
                {
                    HostSpec ipSpec = new HostSpec();
                    ipSpec.Host = address.ToString();
                    ipSpec.Port = spec.Port;
                    ipSpec.Source = spec.Host;
                    ipSpec.SniHost = spec.Host;
                    if (Add(result, seen, ipSpec))
                    {
                        added++;
                        ips.Add(ipSpec.Host);
                    }
                }

                if (notes != null)
                {
                    notes.Add("✓ " + spec.Host + " → " + added + " 个 IP（" + source + "）：" + string.Join("，", ips.ToArray()));
                }
            }

            for (int i = 0; i < result.Count; i++) result[i].Index = i + 1;
            return result;
        }

        private static bool Add(List<HostSpec> list, HashSet<string> seen, HostSpec spec)
        {
            string key = spec.Host + ":" + spec.Port.ToString(CultureInfo.InvariantCulture);
            if (!seen.Add(key)) return false;
            list.Add(spec);
            return true;
        }
    }

    internal sealed class TcpChecker
    {
        private static readonly RemoteCertificateValidationCallback IgnoreCertificateErrors =
            delegate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors sslPolicyErrors) { return true; };

        public static async Task<CheckResult> CheckAsync(HostSpec spec, Settings settings, CancellationToken token)
        {
            CheckResult r = new CheckResult();
            r.Spec = spec;
            r.Index = spec.Index;
            r.Min = double.MaxValue;

            for (int attempt = 0; attempt < settings.Count; attempt++)
            {
                if (token.IsCancellationRequested) break;

                r.Sent++;
                string error = null;
                TcpClient client = null;
                Stopwatch sw = Stopwatch.StartNew();

                try
                {
                    Task connectTask;
                    client = NetUtil.CreateClient(spec.Host, out connectTask, spec.Port);
                    Task timeoutTask = Task.Delay(settings.TimeoutMs);
                    Task finished = await Task.WhenAny(connectTask, timeoutTask).ConfigureAwait(false);

                    if (finished == connectTask)
                    {
                        await connectTask.ConfigureAwait(false);
                        double elapsed = -1;

                        if (settings.UseTls)
                        {
                            double remaining = settings.TimeoutMs - sw.Elapsed.TotalMilliseconds;
                            if (remaining < 100)
                            {
                                sw.Stop();
                                error = "超时";
                            }
                            else
                            {
                                string target = !string.IsNullOrEmpty(spec.SniHost) ? spec.SniHost
                                    : (string.IsNullOrEmpty(settings.Sni) ? spec.Host : settings.Sni);
                                SslStream ssl = new SslStream(client.GetStream(), false, IgnoreCertificateErrors);
                                Task authTask = ssl.AuthenticateAsClientAsync(target, null, SslProtocols.Tls12, false);
                                Task authTimeout = Task.Delay((int)remaining);
                                Task authFinished = await Task.WhenAny(authTask, authTimeout).ConfigureAwait(false);

                                if (authFinished == authTask)
                                {
                                    await authTask.ConfigureAwait(false);
                                    sw.Stop();
                                    elapsed = sw.Elapsed.TotalMilliseconds;
                                }
                                else
                                {
                                    sw.Stop();
                                    error = "TLS 超时";
                                    Observe(authTask);
                                }
                            }
                        }
                        else
                        {
                            sw.Stop();
                            elapsed = sw.Elapsed.TotalMilliseconds;
                        }

                        if (error == null)
                        {
                            r.Ok++;
                            r.Sum += elapsed;
                            r.Last = elapsed;
                            if (elapsed < r.Min) r.Min = elapsed;
                            if (elapsed > r.Max) r.Max = elapsed;
                        }
                    }
                    else
                    {
                        sw.Stop();
                        error = "超时";
                        Observe(connectTask);
                    }
                }
                catch (Exception ex)
                {
                    sw.Stop();
                    error = Describe(ex);
                }
                finally
                {
                    if (client != null) { try { client.Close(); } catch { } }
                }

                if (error != null)
                {
                    r.LastError = error;
                    r.Last = -1;
                }

                if (attempt + 1 < settings.Count && settings.IntervalMs > 0)
                {
                    try { await Task.Delay(settings.IntervalMs, token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
                }
            }

            if (r.Min == double.MaxValue) r.Min = -1;
            return r;
        }

        private static void Observe(Task task)
        {
            task.ContinueWith(
                delegate(Task t) { AggregateException ignored = t.Exception; },
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        private static string Describe(Exception ex)
        {
            AggregateException agg = ex as AggregateException;
            if (agg != null && agg.InnerException != null) ex = agg.InnerException;

            SocketException se = ex as SocketException;
            if (se != null)
            {
                switch (se.SocketErrorCode)
                {
                    case SocketError.ConnectionRefused: return "拒绝连接";
                    case SocketError.TimedOut: return "超时";
                    case SocketError.HostNotFound: return "域名解析失败";
                    case SocketError.HostUnreachable: return "主机不可达";
                    case SocketError.NetworkUnreachable: return "网络不可达";
                    case SocketError.ConnectionReset: return "连接被重置";
                    case SocketError.ConnectionAborted: return "连接中断";
                    default: return "错误 " + se.SocketErrorCode;
                }
            }

            if (ex is OperationCanceledException) return "已取消";
            if (ex is AuthenticationException) return "TLS 握手失败";
            if (ex is IOException) return "连接中断";
            return "错误 " + ex.Message;
        }
    }

    internal sealed class SpeedSample
    {
        public bool Ok;
        public double Mbps = -1;
        public long Bytes;
        public double Seconds;
        public string Error = "";
        public string Note = "";
        public bool Retryable;
        public bool Incomplete;
        public int Attempts = 1;
        public double TtfbMs;

        public static SpeedSample Fail(string error)
        {
            SpeedSample s = new SpeedSample();
            s.Error = error;
            return s;
        }

        public static SpeedSample Fail(string error, bool retryable)
        {
            SpeedSample s = new SpeedSample();
            s.Error = error;
            s.Retryable = retryable;
            return s;
        }
    }

    internal sealed class SpeedUpdate
    {
        public CheckResult Result;
        public SpeedSample Sample;
    }

    internal static class SpeedTester
    {
        private const int HeaderLimit = 65536;
        // 吞吐量只统计首字节之后、跳过前 300ms 慢启动阶段的稳态区间
        private const int WarmupMs = 300;
        // 连续 3 秒收不到任何数据就判定为停滞并自动重试，不再把卡死的连接算成 0.x Mbps
        private const int StallTimeoutMs = 3000;
        private const int MaxAttempts = 3;
        // 复测不需要等满整个超时：4 秒足够判断一条连接是“快车道”还是被限到 1-2 Mbps
        private const int RetryTimeoutMs = 4000;
        private const long MinValidBytes = 4096;

        private static readonly RemoteCertificateValidationCallback IgnoreCertificateErrors =
            delegate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) { return true; };

        public static SpeedSample Run(string url, string ip, int maxBytes, int timeoutMs, CancellationToken token)
        {
            return RunCore(url, ip, maxBytes, timeoutMs, RetryTimeoutMs, MaxAttempts, token);
        }

        /// <summary>首轮“限时未下完”的 IP 稍后复测：首轮最多 5 秒，最多再试 2 次。</summary>
        public static SpeedSample RunDeferred(string url, string ip, int maxBytes, int timeoutMs, CancellationToken token)
        {
            return RunCore(url, ip, maxBytes, Math.Min(timeoutMs, 5000), RetryTimeoutMs, 2, token);
        }

        /// <summary>两次结果取更可信/更快的一次，并把累计尝试次数记到返回样本上。</summary>
        public static SpeedSample Better(SpeedSample a, SpeedSample b)
        {
            if (a == null) return b;
            if (b == null) return a;
            SpeedSample chosen;
            if (a.Ok && b.Ok) chosen = b.Mbps > a.Mbps ? b : a;
            else if (b.Ok && !a.Ok) chosen = b;
            else chosen = a;
            int total = Math.Max(1, a.Attempts) + Math.Max(1, b.Attempts);
            chosen.Attempts = total;
            return chosen;
        }

        private static SpeedSample RunCore(string url, string ip, int maxBytes, int firstTimeoutMs,
            int retryTimeoutMs, int maxAttempts, CancellationToken token)
        {
            SpeedSample best = null;
            SpeedSample last = null;
            int attemptsMade = 0;
            for (int attempt = 1; attempt <= maxAttempts; attempt++)
            {
                if (token.IsCancellationRequested) return SpeedSample.Fail("已取消");
                int attemptTimeout = attempt == 1 ? firstTimeoutMs : Math.Min(firstTimeoutMs, retryTimeoutMs);
                SpeedSample sample = RunOnce(url, ip, maxBytes, attemptTimeout, token);
                attemptsMade = attempt;
                sample.Attempts = attempt;
                if (sample.Ok)
                {
                    if (best == null || sample.Mbps > best.Mbps) best = sample;
                    // 下完了目标字节数，结果完整；否则是“限时未下完”，换一条新连接复测看能否跑到快车道
                    if (!sample.Incomplete)
                    {
                        best.Attempts = attemptsMade;
                        return best;
                    }
                    last = sample;
                    // 给对端/路径一个短暂缓冲，再换一条新 TCP 连接复测
                    try
                    {
                        if (token.WaitHandle.WaitOne(200)) return SpeedSample.Fail("已取消");
                    }
                    catch (ObjectDisposedException) { return SpeedSample.Fail("已取消"); }
                    continue;
                }
                last = sample;
                if (!sample.Retryable)
                {
                    if (best != null) { best.Attempts = attemptsMade; return best; }
                    return sample;
                }
                // 短暂停顿后重试；用 WaitHandle 等待以便“停止”按钮能立即中断
                try
                {
                    if (token.WaitHandle.WaitOne(150)) return SpeedSample.Fail("已取消");
                }
                catch (ObjectDisposedException) { return SpeedSample.Fail("已取消"); }
            }
            if (best != null)
            {
                best.Attempts = attemptsMade;
                return best;
            }
            if (last == null) last = SpeedSample.Fail("未知错误");
            return last;
        }

        private static SpeedSample RunOnce(string url, string ip, int maxBytes, int timeoutMs, CancellationToken token)
        {
            TcpClient client = null;
            Stopwatch total = new Stopwatch();
            CancellationTokenRegistration registration = default(CancellationTokenRegistration);

            try
            {
                Uri uri;
                if (!Uri.TryCreate(url, UriKind.Absolute, out uri)) return SpeedSample.Fail("测速地址无效");

                bool tls;
                if (string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)) tls = true;
                else if (string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase)) tls = false;
                else return SpeedSample.Fail("仅支持 http/https");

                string host = uri.Host;
                int port = uri.Port;
                string path = uri.PathAndQuery;
                if (string.IsNullOrEmpty(path)) path = "/";
                if (string.IsNullOrEmpty(host)) return SpeedSample.Fail("测速地址无效");

                Task connectTask;
                client = NetUtil.CreateClient(ip, out connectTask, port);
                client.ReceiveTimeout = 5000;
                TcpClient activeClient = client;
                registration = token.Register(delegate { try { activeClient.Close(); } catch { } });

                total.Start();
                if (!connectTask.Wait(timeoutMs))
                {
                    Observe(connectTask);
                    return SpeedSample.Fail("连接超时");
                }
                if (connectTask.IsFaulted) return SpeedSample.Fail(Describe(connectTask.Exception));

                Stream stream = client.GetStream();
                if (tls)
                {
                    int remaining = timeoutMs - (int)total.ElapsedMilliseconds;
                    if (remaining < 100) return SpeedSample.Fail("连接超时");

                    SslStream ssl = new SslStream(stream, false, IgnoreCertificateErrors);
                    Task authTask = ssl.AuthenticateAsClientAsync(host, null, SslProtocols.Tls12, false);
                    if (!authTask.Wait(remaining))
                    {
                        Observe(authTask);
                        return SpeedSample.Fail("TLS 握手超时");
                    }
                    if (authTask.IsFaulted) return SpeedSample.Fail(Describe(authTask.Exception));
                    stream = ssl;
                }

                string hostHeader = uri.IsDefaultPort ? host : host + ":" + port.ToString(CultureInfo.InvariantCulture);
                string request = "GET " + path + " HTTP/1.1\r\n"
                    + "Host: " + hostHeader + "\r\n"
                    + "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\n"
                    + "Accept: */*\r\n"
                    + "Accept-Encoding: identity\r\n"
                    + "Connection: close\r\n\r\n";
                byte[] requestBytes = Encoding.ASCII.GetBytes(request);

                total.Restart();
                stream.Write(requestBytes, 0, requestBytes.Length);
                stream.Flush();

                long frequency = Stopwatch.Frequency;
                long warmupTicks = WarmupMs * frequency / 1000;
                byte[] buffer = new byte[65536];
                byte[] header = new byte[HeaderLimit];
                int headerLength = 0;
                int headerEnd = -1;
                double ttfbMs = 0;
                long lastReadTimestamp = 0;

                // 先读完响应头。首字节时间（TTFB）只用于展示，不计入吞吐量。
                while (headerEnd < 0)
                {
                    if (token.IsCancellationRequested) return SpeedSample.Fail("已取消");
                    int remainingOverall = timeoutMs - (int)total.ElapsedMilliseconds;
                    if (remainingOverall <= 0) return SpeedSample.Fail("读取响应超时", true);
                    try { stream.ReadTimeout = Math.Max(1, Math.Min(remainingOverall, StallTimeoutMs)); }
                    catch { }

                    int n;
                    try { n = stream.Read(buffer, 0, buffer.Length); }
                    catch (IOException)
                    {
                        if (token.IsCancellationRequested) return SpeedSample.Fail("已取消");
                        return SpeedSample.Fail("读取响应超时", true);
                    }
                    catch (ObjectDisposedException) { return SpeedSample.Fail("已取消"); }

                    if (n <= 0) return SpeedSample.Fail("服务器未返回数据", true);
                    if (headerLength + n > header.Length) return SpeedSample.Fail("响应头过大");
                    lastReadTimestamp = Stopwatch.GetTimestamp();
                    if (ttfbMs <= 0) ttfbMs = total.Elapsed.TotalMilliseconds;

                    Buffer.BlockCopy(buffer, 0, header, headerLength, n);
                    headerLength += n;
                    headerEnd = FindHeaderEnd(header, headerLength);
                }

                int bodyStart = headerEnd + 4;
                int initialBody = bodyStart < headerLength ? headerLength - bodyStart : 0;

                string headerText = Encoding.ASCII.GetString(header, 0, headerEnd);
                string[] lines = headerText.Split(new string[] { "\r\n" }, StringSplitOptions.None);
                if (lines.Length == 0) return SpeedSample.Fail("无效响应");

                int status = ParseStatus(lines[0]);
                if (status < 200 || status >= 300)
                {
                    string detail = "";
                    if (initialBody > 0 && initialBody <= 64 && bodyStart >= 0 && bodyStart + initialBody <= headerLength)
                    {
                        detail = Encoding.ASCII.GetString(header, bodyStart, initialBody).Trim();
                        if (detail.StartsWith("<", StringComparison.Ordinal)) detail = "";
                    }
                    string message = "HTTP " + status.ToString(CultureInfo.InvariantCulture);
                    if (detail.Length > 0) message += " " + Fmt.Shorten(detail, 30);
                    return SpeedSample.Fail(message);
                }

                long contentLength = -1;
                for (int i = 1; i < lines.Length; i++)
                {
                    string line = lines[i];
                    int colon = line.IndexOf(':');
                    if (colon <= 0) continue;
                    string name = line.Substring(0, colon).Trim();
                    if (!string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase)) continue;
                    long cl;
                    if (long.TryParse(line.Substring(colon + 1).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out cl))
                        contentLength = cl;
                }

                int target = maxBytes;
                if (contentLength >= 0 && contentLength < target) target = (int)contentLength;
                if (target < 1) target = 1;
                if (initialBody > target) initialBody = target;

                long totalBodyBytes = initialBody;
                long firstBodyTimestamp = initialBody > 0 ? lastReadTimestamp : 0;
                long lastDataTimestamp = firstBodyTimestamp;
                long measureStartTimestamp = 0;
                long measuredBytes = 0;
                bool eof = false;
                bool timedOut = false;
                bool stalled = false;
                bool interrupted = false;

                while (totalBodyBytes < target)
                {
                    if (token.IsCancellationRequested) return SpeedSample.Fail("已取消");
                    int remainingOverall = timeoutMs - (int)total.ElapsedMilliseconds;
                    if (remainingOverall <= 0) { timedOut = true; break; }

                    int readTimeout = Math.Min(remainingOverall, StallTimeoutMs);
                    if (lastDataTimestamp != 0)
                    {
                        long gapMs = (Stopwatch.GetTimestamp() - lastDataTimestamp) * 1000 / frequency;
                        int stallLeft = (int)Math.Max(1, StallTimeoutMs - gapMs);
                        if (stallLeft < readTimeout) readTimeout = stallLeft;
                    }
                    try { stream.ReadTimeout = Math.Max(1, readTimeout); }
                    catch { }

                    int want = (int)Math.Min(buffer.Length, target - totalBodyBytes);
                    int n;
                    try { n = stream.Read(buffer, 0, want); }
                    catch (IOException)
                    {
                        if (token.IsCancellationRequested) return SpeedSample.Fail("已取消");
                        long now = Stopwatch.GetTimestamp();
                        long gapMs = lastDataTimestamp == 0 ? StallTimeoutMs : (now - lastDataTimestamp) * 1000 / frequency;
                        if (gapMs >= StallTimeoutMs - 300) stalled = true;
                        else if (total.ElapsedMilliseconds >= timeoutMs - 100) timedOut = true;
                        else interrupted = true;
                        break;
                    }
                    catch (ObjectDisposedException)
                    {
                        if (token.IsCancellationRequested) return SpeedSample.Fail("已取消");
                        interrupted = true;
                        break;
                    }

                    if (n <= 0) { eof = true; break; }

                    long nowTicks = Stopwatch.GetTimestamp();
                    totalBodyBytes += n;
                    if (firstBodyTimestamp == 0) firstBodyTimestamp = nowTicks;
                    lastDataTimestamp = nowTicks;

                    if (measureStartTimestamp == 0)
                    {
                        if (nowTicks - firstBodyTimestamp >= warmupTicks)
                        {
                            measureStartTimestamp = nowTicks;
                            measuredBytes = 0;
                        }
                    }
                    else
                    {
                        measuredBytes += n;
                    }
                }

                total.Stop();
                long endTimestamp = Stopwatch.GetTimestamp();
                if (token.IsCancellationRequested) return SpeedSample.Fail("已取消");

                string mbText = (totalBodyBytes / 1048576.0).ToString("0.0", CultureInfo.InvariantCulture);
                bool reachedTarget = totalBodyBytes >= target;

                if (stalled)
                    return SpeedSample.Fail("下载停滞（" + mbText + " MB 后 " + (StallTimeoutMs / 1000) + " 秒无数据）", true);
                if (interrupted)
                    return SpeedSample.Fail("连接中断（已收到 " + mbText + " MB）", true);
                if (eof && !reachedTarget && contentLength >= 0)
                    return SpeedSample.Fail("下载不完整（" + mbText + " MB 后提前断开）", true);
                if (!reachedTarget && !eof && !timedOut)
                    return SpeedSample.Fail("连接中断（已收到 " + mbText + " MB）", true);

                if (totalBodyBytes < MinValidBytes)
                    return SpeedSample.Fail("数据过少（" + totalBodyBytes.ToString(CultureInfo.InvariantCulture) + " 字节）");

                // 稳态区间：首字节后跳过 WarmupMs 的慢启动阶段，至少要有 200ms 且 64KB 的样本才采用
                long rateBytes = 0;
                double rateSeconds = 0;
                if (measureStartTimestamp != 0)
                {
                    double steadySeconds = (endTimestamp - measureStartTimestamp) / (double)frequency;
                    if (steadySeconds >= 0.2 && measuredBytes >= 65536)
                    {
                        rateBytes = measuredBytes;
                        rateSeconds = steadySeconds;
                    }
                }
                if (rateBytes == 0)
                {
                    // 极快（整个下载在预热期内完成）或极慢的兜底：按整次请求的平均速率
                    rateBytes = totalBodyBytes;
                    rateSeconds = total.Elapsed.TotalSeconds;
                }
                if (rateSeconds < 0.001) rateSeconds = 0.001;

                SpeedSample result = new SpeedSample();
                result.Ok = true;
                result.Bytes = rateBytes;
                result.Seconds = rateSeconds;
                result.Mbps = rateBytes * 8.0 / rateSeconds / 1000000.0;
                result.TtfbMs = ttfbMs;
                if (timedOut && !reachedTarget)
                {
                    result.Note = "限时" + (timeoutMs / 1000) + "s·已下" + mbText + "MB";
                    result.Incomplete = true;
                }
                return result;
            }
            catch (Exception ex)
            {
                return SpeedSample.Fail(Describe(ex));
            }
            finally
            {
                try { registration.Dispose(); } catch { }
                if (client != null) { try { client.Close(); } catch { } }
            }
        }

        private static int FindHeaderEnd(byte[] buffer, int length)
        {
            for (int i = 0; i + 3 < length; i++)
            {
                if (buffer[i] == 13 && buffer[i + 1] == 10 && buffer[i + 2] == 13 && buffer[i + 3] == 10)
                    return i;
            }
            return -1;
        }

        private static int ParseStatus(string statusLine)
        {
            string[] parts = statusLine.Split(' ');
            int code;
            if (parts.Length >= 2 && int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out code))
                return code;
            return 0;
        }

        private static string Describe(Exception ex)
        {
            AggregateException agg = ex as AggregateException;
            if (agg != null && agg.InnerException != null) ex = agg.InnerException;

            SocketException se = ex as SocketException;
            if (se != null)
            {
                switch (se.SocketErrorCode)
                {
                    case SocketError.ConnectionRefused: return "拒绝连接";
                    case SocketError.TimedOut: return "超时";
                    case SocketError.HostNotFound: return "域名解析失败";
                    case SocketError.HostUnreachable: return "主机不可达";
                    case SocketError.NetworkUnreachable: return "网络不可达";
                    case SocketError.ConnectionReset: return "连接被重置";
                }
            }

            if (ex is AuthenticationException) return "TLS 握手失败";
            if (ex is IOException) return "连接中断";
            return Fmt.Shorten("错误 " + ex.Message, 40);
        }

        private static void Observe(Task task)
        {
            task.ContinueWith(
                delegate(Task t) { AggregateException ignored = t.Exception; },
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }

    internal sealed class Settings
    {
        public int Port = 443;
        public int Count = 4;
        public int TimeoutMs = 1000;
        public int IntervalMs = 100;
        public int Concurrency = 32;
        public bool UseTls = false;
        public string Sni = "cloudflare.com";
        public ResolveMode Resolve = ResolveMode.All;
        public string SpeedUrl = "https://speed.cloudflare.com/__down?bytes=10000000";
        public int SpeedSizeMb = 10;
        public int SpeedTimeoutSec = 20;
        public int SpeedConcurrency = 1;
    }

    internal static class Fmt
    {
        public static string Num(double value, int digits)
        {
            if (value < 0) return "-";
            return value.ToString("F" + digits.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
        }

        public static string Loss(double pct)
        {
            if (pct <= 0.0001) return "0%";
            return pct.ToString("0.#", CultureInfo.InvariantCulture) + "%";
        }

        public static string StatusText(CheckResult r)
        {
            if (r.Sent == 0) return "未测试";
            if (r.Ok == r.Sent) return "正常";
            if (r.Ok > 0) return "丢包 " + Loss(r.Loss);
            if (r.LastError != null && r.LastError.Length > 0) return Shorten(r.LastError, 44);
            return "失败";
        }

        public static string MinText(CheckResult r)
        {
            return r.Ok > 0 ? Num(r.Min, 1) : "-";
        }

        public static string AvgText(CheckResult r)
        {
            return r.Ok > 0 ? Num(r.Avg, 1) : "-";
        }

        public static string MaxText(CheckResult r)
        {
            return r.Ok > 0 ? Num(r.Max, 1) : "-";
        }

        public static string LastText(CheckResult r)
        {
            return r.Ok > 0 ? Num(r.Last, 1) : "-";
        }

        public static string SpeedMbpsText(CheckResult r)
        {
            return r.Mbps >= 0 ? Num(r.Mbps, 1) : "-";
        }

        public static string SpeedStatusText(CheckResult r)
        {
            if (!r.SpeedAttempted) return "-";
            if (r.Mbps >= 0)
            {
                if (r.SpeedAttempts > 1)
                {
                    string retry = "重试" + (r.SpeedAttempts - 1).ToString(CultureInfo.InvariantCulture) + "次";
                    if (!string.IsNullOrEmpty(r.SpeedNote)) return Shorten(retry + "·" + r.SpeedNote, 40);
                    return "正常·" + retry;
                }
                if (!string.IsNullOrEmpty(r.SpeedNote)) return Shorten(r.SpeedNote, 40);
                return "正常";
            }
            return Shorten(r.SpeedError, 40);
        }

        public static string SpeedCsvValue(CheckResult r)
        {
            return r.Mbps >= 0 ? r.Mbps.ToString("0.0", CultureInfo.InvariantCulture) : "";
        }

        public static string Shorten(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "";
            s = s.Replace("\r", " ").Replace("\n", " ");
            if (s.Length <= max) return s;
            return s.Substring(0, max - 1) + "…";
        }

        public static string ReadTextSmart(string path)
        {
            byte[] data = File.ReadAllBytes(path);
            if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE)
                return Encoding.Unicode.GetString(data, 2, data.Length - 2);
            if (data.Length >= 2 && data[0] == 0xFE && data[1] == 0xFF)
                return Encoding.BigEndianUnicode.GetString(data, 2, data.Length - 2);

            string text;
            try
            {
                UTF8Encoding strict = new UTF8Encoding(false, true);
                text = strict.GetString(data);
            }
            catch (DecoderFallbackException)
            {
                text = Encoding.Default.GetString(data);
            }
            if (text.Length > 0 && text[0] == '\uFEFF') text = text.Substring(1);
            return text;
        }

        public static string CsvField(string s)
        {
            if (s == null) return "";
            if (s.IndexOfAny(new char[] { ',', '"', '\r', '\n' }) >= 0)
                return "\"" + s.Replace("\"", "\"\"") + "\"";
            return s;
        }
    }

    internal sealed class MainForm : Form
    {
        private const string DefaultSpeedUrl = "https://speed.cloudflare.com/__down?bytes=10000000";

        private readonly string _iniPath;
        private readonly bool _demo;
        private readonly bool _noDetect;
        private readonly bool _demoSpeed;
        private readonly string _startupFile;

        private TextBox _input;
        private NumericUpDown _port;
        private NumericUpDown _count;
        private NumericUpDown _timeout;
        private NumericUpDown _interval;
        private NumericUpDown _concurrency;
        private CheckBox _tls;
        private TextBox _sni;
        private RadioButton _radAll;
        private RadioButton _radV4;
        private RadioButton _radV6;

        private TextBox _speedUrl;
        private NumericUpDown _speedSize;
        private NumericUpDown _speedTimeout;
        private NumericUpDown _speedConcurrency;

        private ListView _list;
        private Label _proxyBanner;
        private StatusStrip _status;
        private ToolStripStatusLabel _lblTotal;
        private ToolStripStatusLabel _lblDone;
        private ToolStripStatusLabel _lblOk;
        private ToolStripStatusLabel _lblFail;
        private ToolStripStatusLabel _lblAvg;
        private ToolStripStatusLabel _lblState;
        private ToolStripProgressBar _progress;

        private Button _btnStart;
        private Button _btnStop;
        private Button _btnImport;
        private Button _btnPaste;
        private Button _btnExport;
        private Button _btnClear;
        private Button _btnDns;
        private Button _btnSpeed;
        private Button _btnUpdate;
        private string _updateUrl;
        private bool _checkingUpdate;
        private SplitContainer _split;
        private readonly System.Windows.Forms.Timer _drainTimer;
        private readonly System.Windows.Forms.Timer _autoTimer;
        private readonly ConcurrentQueue<CheckResult> _queue = new ConcurrentQueue<CheckResult>();
        private readonly ConcurrentQueue<SpeedUpdate> _speedQueue = new ConcurrentQueue<SpeedUpdate>();
        private readonly List<CheckResult> _results = new List<CheckResult>();
        private readonly Dictionary<CheckResult, ListViewItem> _rowLookup = new Dictionary<CheckResult, ListViewItem>();
        private readonly string[] _headers = new string[] { "#", "地址", "端口", "成功/次数", "丢包", "最小(ms)", "平均(ms)", "最大(ms)", "上次(ms)", "状态", "测速(Mbps)", "测速结果" };

        private CancellationTokenSource _cts;
        private Task _runTask;
        private bool _running;
        private bool _resolving;
        private string _lastResolveSummary;
        private bool _speedMode;
        private bool _demoSpeedStarted;
        private int _total;
        private int _okCount;
        private double _avgSum;
        private int _speedDone;
        private int _speedOk;
        private double _speedSum;
        private int _sortColumn = -1;
        private bool _sortAsc = true;
        private Stopwatch _elapsed;

        public MainForm(string[] args)
        {
            _demo = false;
            _noDetect = false;
            _demoSpeed = false;
            _startupFile = null;
            if (args != null)
            {
                foreach (string a in args)
                {
                    if (string.Equals(a, "--demo", StringComparison.OrdinalIgnoreCase)) _demo = true;
                    else if (string.Equals(a, "--demo-speed", StringComparison.OrdinalIgnoreCase)) _demoSpeed = true;
                    else if (string.Equals(a, "--no-detect", StringComparison.OrdinalIgnoreCase)) _noDetect = true;
                    else if (a.Length > 0 && a[0] != '-' && File.Exists(a)) _startupFile = a;
                }
            }

            _iniPath = Path.Combine(Application.StartupPath, "BatchTcping.ini");
            _updateUrl = AppInfo.UpdateConfigUrl;

            Text = "批量 TCPing 工具 v" + AppInfo.Version;
            Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Regular, GraphicsUnit.Point);
            AutoScaleMode = AutoScaleMode.Font;
            ClientSize = new Size(1320, 820);
            MinimumSize = new Size(1280, 700);
            StartPosition = FormStartPosition.CenterScreen;
            DoubleBuffered = true;
            KeyPreview = true;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch { }

            _drainTimer = new System.Windows.Forms.Timer();
            _drainTimer.Interval = 120;
            _drainTimer.Tick += DrainTimer_Tick;

            _autoTimer = new System.Windows.Forms.Timer();
            _autoTimer.Interval = 900;
            _autoTimer.Tick += AutoTimer_Tick;

            BuildUi();
            LoadSettings();
            _sni.Enabled = _tls.Checked;
            ApplyStartupInput();
        }

        private void BuildUi()
        {
            SuspendLayout();

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 2;
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            Controls.Add(root);

            _split = new SplitContainer();
            _split.Size = new Size(1200, 520);
            _split.Dock = DockStyle.Fill;
            _split.Orientation = Orientation.Horizontal;
            _split.SplitterWidth = 7;
            _split.FixedPanel = FixedPanel.Panel1;
            _split.Panel1MinSize = 300;
            _split.Panel2MinSize = 180;
            _split.Panel1.Padding = new Padding(12, 12, 12, 4);
            _split.Panel2.Padding = new Padding(12, 0, 12, 8);
            root.Controls.Add(_split, 0, 0);

            TableLayoutPanel topLayout = new TableLayoutPanel();
            topLayout.Dock = DockStyle.Fill;
            topLayout.ColumnCount = 2;
            topLayout.RowCount = 1;
            topLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 430F));
            topLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            topLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            _split.Panel1.Controls.Add(topLayout);

            GroupBox inputGroup = new GroupBox();
            inputGroup.Text = "① 主机列表（每行一个，可直接从 Excel 粘贴）";
            inputGroup.Dock = DockStyle.Fill;
            inputGroup.Margin = new Padding(0, 0, 10, 0);
            inputGroup.Padding = new Padding(10, 8, 10, 10);
            inputGroup.ForeColor = Color.FromArgb(60, 60, 60);

            _input = new TextBox();
            _input.Multiline = true;
            _input.Dock = DockStyle.Fill;
            _input.ScrollBars = ScrollBars.Vertical;
            _input.WordWrap = false;
            _input.AcceptsReturn = true;
            _input.AcceptsTab = true;
            _input.Font = new Font("Consolas", 10F);
            _input.BorderStyle = BorderStyle.FixedSingle;
            _input.HideSelection = true;
            _input.AllowDrop = true;
            _input.DragEnter += Input_DragEnter;
            _input.DragDrop += Input_DragDrop;
            inputGroup.Controls.Add(_input);
            topLayout.Controls.Add(inputGroup, 0, 0);

            Panel right = new Panel();
            right.Dock = DockStyle.Fill;
            right.Padding = new Padding(4, 0, 0, 0);
            topLayout.Controls.Add(right, 1, 0);

            FlowLayoutPanel flow = new FlowLayoutPanel();
            flow.Dock = DockStyle.Fill;
            flow.FlowDirection = FlowDirection.TopDown;
            flow.WrapContents = false;
            flow.AutoScroll = true;
            right.Controls.Add(flow);

            _port = MakeNumeric(1, 65535, 443, 1);
            _count = MakeNumeric(1, 20, 4, 1);
            _timeout = MakeNumeric(100, 10000, 1000, 100);
            _interval = MakeNumeric(0, 5000, 100, 50);
            _concurrency = MakeNumeric(1, 256, 32, 1);

            _tls = new CheckBox();
            _tls.Text = "TLS 握手";
            _tls.AutoSize = true;
            _tls.Location = new Point(0, 23);
            _tls.CheckedChanged += Tls_CheckedChanged;

            _sni = new TextBox();
            _sni.Text = "cloudflare.com";
            _sni.Location = new Point(0, 21);
            _sni.Width = 112;

            _speedUrl = new TextBox();
            _speedUrl.Text = DefaultSpeedUrl;
            _speedUrl.Location = new Point(70, 23);
            _speedUrl.Width = 430;

            _speedSize = MakeNumeric(1, 100, 10, 1);
            _speedTimeout = MakeNumeric(5, 120, 20, 5);
            _speedConcurrency = MakeNumeric(1, 8, 1, 1);

            FlowLayoutPanel fields = new FlowLayoutPanel();
            fields.AutoSize = true;
            fields.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            fields.FlowDirection = FlowDirection.LeftToRight;
            fields.WrapContents = true;
            fields.Margin = new Padding(0, 0, 0, 2);
            Panel tlsPanel = new Panel();
            tlsPanel.Width = 92;
            tlsPanel.Height = 52;
            tlsPanel.Margin = new Padding(0, 0, 8, 2);
            Label tlsLabel = new Label();
            tlsLabel.Text = "检测方式";
            tlsLabel.AutoSize = true;
            tlsLabel.Location = new Point(0, 0);
            tlsLabel.ForeColor = Color.FromArgb(80, 80, 80);
            tlsPanel.Controls.Add(tlsLabel);
            tlsPanel.Controls.Add(_tls);

            Panel sniPanel = new Panel();
            sniPanel.Width = 124;
            sniPanel.Height = 52;
            sniPanel.Margin = new Padding(0, 0, 8, 2);
            Label sniLabel = new Label();
            sniLabel.Text = "SNI（TLS）";
            sniLabel.AutoSize = true;
            sniLabel.Location = new Point(0, 0);
            sniLabel.ForeColor = Color.FromArgb(80, 80, 80);
            sniPanel.Controls.Add(sniLabel);
            sniPanel.Controls.Add(_sni);

            Panel resolvePanel = new Panel();
            resolvePanel.Width = 172;
            resolvePanel.Height = 52;
            resolvePanel.Margin = new Padding(0, 0, 8, 2);
            Label resolveLabel = new Label();
            resolveLabel.Text = "域名解析";
            resolveLabel.AutoSize = true;
            resolveLabel.Location = new Point(0, 0);
            resolveLabel.ForeColor = Color.FromArgb(80, 80, 80);
            resolvePanel.Controls.Add(resolveLabel);

            _radAll = MakeRadio("全部", 0, resolvePanel, 20);
            _radV4 = MakeRadio("仅v4", 50, resolvePanel, 20);
            _radV6 = MakeRadio("仅v6", 104, resolvePanel, 20);
            _radAll.Checked = true;

            fields.Controls.Add(MakeField("端口", _port, 76));
            fields.Controls.Add(MakeField("次数", _count, 56));
            fields.Controls.Add(MakeField("超时 ms", _timeout, 84));
            fields.Controls.Add(MakeField("间隔 ms", _interval, 84));
            fields.Controls.Add(MakeField("并发", _concurrency, 56));
            fields.Controls.Add(tlsPanel);
            fields.Controls.Add(sniPanel);
            fields.Controls.Add(resolvePanel);
            flow.Controls.Add(fields);

            GroupBox speedGroup = new GroupBox();
            speedGroup.Text = "② 批量测速（可直接测左侧主机，无需先 TCPing）";
            speedGroup.Width = 810;
            speedGroup.Height = 104;
            speedGroup.Margin = new Padding(0, 0, 0, 4);
            speedGroup.ForeColor = Color.FromArgb(60, 60, 60);

            Label urlLabel = new Label();
            urlLabel.Text = "测速地址";
            urlLabel.AutoSize = true;
            urlLabel.Location = new Point(10, 27);
            speedGroup.Controls.Add(urlLabel);
            speedGroup.Controls.Add(_speedUrl);

            _btnSpeed = MakeButton("开始测速", 168, 32, false);
            _btnSpeed.Location = new Point(510, 21);
            speedGroup.Controls.Add(_btnSpeed);

            Label sizeLabel = new Label();
            sizeLabel.Text = "大小 MB";
            sizeLabel.AutoSize = true;
            sizeLabel.Location = new Point(10, 68);
            speedGroup.Controls.Add(sizeLabel);
            _speedSize.Location = new Point(72, 64);
            _speedSize.Width = 54;
            speedGroup.Controls.Add(_speedSize);

            Label speedTimeoutLabel = new Label();
            speedTimeoutLabel.Text = "超时 s";
            speedTimeoutLabel.AutoSize = true;
            speedTimeoutLabel.Location = new Point(136, 68);
            speedGroup.Controls.Add(speedTimeoutLabel);
            _speedTimeout.Location = new Point(190, 64);
            _speedTimeout.Width = 54;
            speedGroup.Controls.Add(_speedTimeout);

            Label speedConcLabel = new Label();
            speedConcLabel.Text = "并发";
            speedConcLabel.AutoSize = true;
            speedConcLabel.Location = new Point(258, 68);
            speedGroup.Controls.Add(speedConcLabel);
            _speedConcurrency.Location = new Point(306, 64);
            _speedConcurrency.Width = 48;
            speedGroup.Controls.Add(_speedConcurrency);

            Label speedHint = new Label();
            speedHint.Text = "稳态测速：跳过慢启动、停滞自动重试；冲排名请把并发设为 1，并发>1 会互相抢带宽";
            speedHint.AutoSize = false;
            speedHint.Width = 440;
            speedHint.Height = 30;
            speedHint.Location = new Point(370, 64);
            speedHint.ForeColor = Color.FromArgb(120, 120, 120);
            speedGroup.Controls.Add(speedHint);

            flow.Controls.Add(speedGroup);

            _btnStart = MakeButton("开始测试 (Ctrl+Enter)", 148, 36, true);
            _btnStop = MakeButton("停止 (Esc)", 96, 36, false);
            _btnImport = MakeButton("导入文件…", 96, 32, false);
            _btnPaste = MakeButton("粘贴", 70, 32, false);
            _btnExport = MakeButton("导出 CSV", 90, 32, false);
            _btnClear = MakeButton("清空", 70, 32, false);
            _btnDns = MakeButton("添加 DNS…", 104, 32, false);
            _btnUpdate = MakeButton("检查更新", 96, 32, false);

            FlowLayoutPanel primaryRow = new FlowLayoutPanel();
            primaryRow.AutoSize = true;
            primaryRow.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            primaryRow.FlowDirection = FlowDirection.LeftToRight;
            primaryRow.WrapContents = true;
            primaryRow.Margin = new Padding(0, 0, 0, 2);
            primaryRow.Controls.Add(_btnStart);
            primaryRow.Controls.Add(_btnStop);
            flow.Controls.Add(primaryRow);

            FlowLayoutPanel secondaryRow = new FlowLayoutPanel();
            secondaryRow.AutoSize = true;
            secondaryRow.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            secondaryRow.FlowDirection = FlowDirection.LeftToRight;
            secondaryRow.WrapContents = true;
            secondaryRow.Margin = new Padding(0, 0, 0, 2);
            secondaryRow.Controls.Add(_btnImport);
            secondaryRow.Controls.Add(_btnPaste);
            secondaryRow.Controls.Add(_btnClear);
            secondaryRow.Controls.Add(_btnExport);
            secondaryRow.Controls.Add(_btnDns);
            secondaryRow.Controls.Add(_btnUpdate);
            flow.Controls.Add(secondaryRow);

            Label hint = new Label();
            hint.AutoSize = false;
            hint.Width = 740;
            hint.Height = 42;
            hint.Margin = new Padding(0, 0, 0, 0);
            hint.ForeColor = Color.FromArgb(120, 120, 120);
            hint.Text = "支持 IPv4 / IPv6 / 域名；域名按上方“域名解析”展开成全部、仅 v4 或仅 v6 的 IP 分别测试（DoH）。Ctrl+A 全选、Ctrl+C 复制、Ctrl+V 粘贴。";
            flow.Controls.Add(hint);

            _list = new ListView();
            _list.Dock = DockStyle.Fill;
            _list.View = View.Details;
            _list.FullRowSelect = true;
            _list.GridLines = true;
            _list.MultiSelect = true;
            _list.HideSelection = false;
            _list.BorderStyle = BorderStyle.FixedSingle;
            _list.ShowItemToolTips = true;
            _list.Font = new Font("Microsoft YaHei UI", 9F);
            int[] widths = new int[] { 46, 300, 56, 86, 62, 76, 76, 76, 76, 170, 92, 190 };
            for (int i = 0; i < _headers.Length; i++)
            {
                HorizontalAlignment align = HorizontalAlignment.Left;
                if (i == 0 || i == 2 || (i >= 3 && i <= 8) || i == 10) align = HorizontalAlignment.Right;
                _list.Columns.Add(_headers[i], widths[i], align);
            }
            _list.ColumnClick += List_ColumnClick;
            _list.DoubleClick += List_DoubleClick;
            _list.KeyDown += List_KeyDown;

            ContextMenuStrip listMenu = new ContextMenuStrip();
            listMenu.Items.Add("复制选中 IP", null, delegate { CopySelectedAddresses(); });
            listMenu.Items.Add("复制全部成功 IP", null, delegate { CopySuccessHosts(); });
            listMenu.Items.Add("复制最快 IP", null, delegate { CopyFastestHosts(); });
            listMenu.Items.Add("复制表格", null, delegate { CopyTable(); });
            listMenu.Items.Add(new ToolStripSeparator());
            listMenu.Items.Add("全选", null, delegate { SelectAllRows(); });
            listMenu.Items.Add(new ToolStripSeparator());
            listMenu.Items.Add("对选中 IP 测速", null, delegate { StartSpeedTest(); });
            _list.ContextMenuStrip = listMenu;

            ContextMenuStrip inputMenu = new ContextMenuStrip();
            inputMenu.Items.Add("全选 (Ctrl+A)", null, delegate { _input.SelectAll(); });
            inputMenu.Items.Add("复制 (Ctrl+C)", null, delegate { _input.Copy(); });
            inputMenu.Items.Add(new ToolStripSeparator());
            inputMenu.Items.Add("粘贴 (Ctrl+V)", null, delegate { PasteFromClipboard(); });
            inputMenu.Items.Add(new ToolStripSeparator());
            inputMenu.Items.Add("清空", null, delegate { _input.Clear(); _input.Focus(); });
            _input.ContextMenuStrip = inputMenu;
            _proxyBanner = new Label();
            _proxyBanner.Text = "⚠ 检测到本机代理/TUN 接管了 TCP 连接（192.0.2.1 也能秒连），TCP 延迟和测速都会走代理。\r\n请关闭 TUN 后重测，或勾选“TLS 握手”模式（需 SNI）；点击本行可重新检测。";
            _proxyBanner.AutoSize = false;
            _proxyBanner.Height = 50;
            _proxyBanner.Dock = DockStyle.Fill;
            _proxyBanner.Visible = false;
            _proxyBanner.BackColor = Color.FromArgb(255, 243, 224);
            _proxyBanner.ForeColor = Color.FromArgb(150, 78, 0);
            _proxyBanner.TextAlign = ContentAlignment.MiddleLeft;
            _proxyBanner.Padding = new Padding(10, 4, 10, 4);
            _proxyBanner.Margin = new Padding(0, 0, 0, 6);
            _proxyBanner.Cursor = Cursors.Hand;
            _proxyBanner.Click += ProxyBanner_Click;

            TableLayoutPanel resultsLayout = new TableLayoutPanel();
            resultsLayout.Dock = DockStyle.Fill;
            resultsLayout.ColumnCount = 1;
            resultsLayout.RowCount = 2;
            resultsLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            resultsLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            resultsLayout.Controls.Add(_proxyBanner, 0, 0);
            resultsLayout.Controls.Add(_list, 0, 1);
            _split.Panel2.Controls.Add(resultsLayout);

            _status = new StatusStrip();
            _status.Dock = DockStyle.Fill;
            _status.SizingGrip = false;
            _status.Font = new Font("Microsoft YaHei UI", 9F);
            _status.Margin = new Padding(0);
            _lblTotal = MakeStatusLabel("主机 0");
            _lblDone = MakeStatusLabel("完成 0");
            _lblOk = MakeStatusLabel("成功 0");
            _lblFail = MakeStatusLabel("失败 0");
            _lblAvg = MakeStatusLabel("平均 -");
            _lblState = new ToolStripStatusLabel("就绪");
            _lblState.Spring = true;
            _lblState.TextAlign = ContentAlignment.MiddleRight;
            _progress = new ToolStripProgressBar();
            _progress.Size = new Size(190, 16);
            _progress.Visible = false;
            _status.Items.Add(_lblTotal);
            _status.Items.Add(_lblDone);
            _status.Items.Add(_lblOk);
            _status.Items.Add(_lblFail);
            _status.Items.Add(_lblAvg);
            _status.Items.Add(_progress);
            _status.Items.Add(_lblState);
            root.Controls.Add(_status, 0, 1);

            _btnStart.Click += delegate { StartRun(); };
            _btnStop.Click += delegate { StopRun(); };
            _btnImport.Click += delegate { ImportFile(); };
            _btnPaste.Click += delegate { PasteFromClipboard(); };
            _btnExport.Click += delegate { ExportCsv(); };
            _btnClear.Click += delegate { ClearAll(); };
            _btnSpeed.Click += delegate { StartSpeedTest(); };
            _btnDns.Click += delegate { OpenDnsDialog(); };
            _btnUpdate.Click += delegate { CheckForUpdates(); };

            ResumeLayout(true);
        }

        private static RadioButton MakeRadio(string text, int x, Control parent, int y)
        {
            RadioButton r = new RadioButton();
            r.Text = text;
            r.AutoSize = true;
            r.Location = new Point(x, y);
            parent.Controls.Add(r);
            return r;
        }

        private static NumericUpDown MakeNumeric(int min, int max, int value, int increment)
        {
            NumericUpDown n = new NumericUpDown();
            n.Minimum = min;
            n.Maximum = max;
            n.Increment = increment;
            n.Value = value;
            n.ThousandsSeparator = false;
            n.TextAlign = HorizontalAlignment.Left;
            return n;
        }

        private static Panel MakeField(string label, NumericUpDown num, int width)
        {
            Panel p = new Panel();
            p.Width = width;
            p.Height = 52;
            p.Margin = new Padding(0, 0, 8, 2);

            Label l = new Label();
            l.Text = label;
            l.AutoSize = true;
            l.Location = new Point(0, 0);
            l.ForeColor = Color.FromArgb(80, 80, 80);

            num.Location = new Point(0, 20);
            num.Width = width - 4;

            p.Controls.Add(l);
            p.Controls.Add(num);
            return p;
        }

        private static Button MakeButton(string text, int width, int height, bool accent)
        {
            Button b = new Button();
            b.Text = text;
            b.Width = width;
            b.Height = height;
            b.FlatStyle = FlatStyle.Flat;
            b.UseVisualStyleBackColor = false;
            b.Margin = new Padding(0, 0, 8, 6);
            b.Cursor = Cursors.Hand;
            if (accent)
            {
                b.BackColor = Color.FromArgb(0, 120, 212);
                b.ForeColor = Color.White;
                b.FlatAppearance.BorderSize = 0;
                b.FlatAppearance.MouseOverBackColor = Color.FromArgb(0, 100, 190);
                b.FlatAppearance.MouseDownBackColor = Color.FromArgb(0, 80, 160);
            }
            else
            {
                b.BackColor = Color.FromArgb(252, 252, 252);
                b.ForeColor = Color.FromArgb(40, 40, 40);
                b.FlatAppearance.BorderSize = 1;
                b.FlatAppearance.BorderColor = Color.FromArgb(190, 195, 205);
                b.FlatAppearance.MouseOverBackColor = Color.FromArgb(238, 242, 248);
            }
            return b;
        }

        private static ToolStripStatusLabel MakeStatusLabel(string text)
        {
            ToolStripStatusLabel l = new ToolStripStatusLabel(text);
            l.Padding = new Padding(0, 0, 16, 0);
            return l;
        }

        private void ApplyStartupInput()
        {
            if (_startupFile != null)
            {
                try
                {
                    _input.Text = Fmt.ReadTextSmart(_startupFile);
                    int n = HostParser.Parse(_input.Text, (int)_port.Value).Count;
                    _lblState.Text = "已载入 " + n + " 个主机";
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "读取文件失败：" + ex.Message, "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }

            if (_demo)
            {
                _input.Text = string.Join("\r\n", new string[]
                {
                    "1.1.1.1", "8.8.8.8", "223.5.5.5", "119.29.29.29", "192.0.2.1", "203.0.113.7", "104.16.132.229"
                });
            }
            _input.SelectionStart = 0;
            _input.SelectionLength = 0;
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            try { _split.SplitterDistance = 330; }
            catch { }
            _drainTimer.Start();
            if (!_noDetect) StartProxyDetection(false);
            if (_demo || _demoSpeed) _autoTimer.Start();
            else
            {
                _input.Focus();
                _input.SelectionStart = 0;
                _input.SelectionLength = 0;
            }
            _input.SelectionStart = 0;
            _input.SelectionLength = 0;
        }

        private void AutoTimer_Tick(object sender, EventArgs e)
        {
            _autoTimer.Stop();
            StartRun();
        }

        private void Tls_CheckedChanged(object sender, EventArgs e)
        {
            if (_sni != null) _sni.Enabled = _tls.Checked;
        }

        private void StartProxyDetection(bool notify)
        {
            Task.Run(async delegate
            {
                bool intercepted = false;
                try
                {
                    using (TcpClient c = new TcpClient())
                    {
                        Task t = c.ConnectAsync("192.0.2.1", 443);
                        Task done = await Task.WhenAny(t, Task.Delay(700)).ConfigureAwait(false);
                        if (done == t)
                        {
                            try
                            {
                                await t.ConfigureAwait(false);
                                intercepted = true;
                            }
                            catch { }
                        }
                        else
                        {
                            Task observe = t.ContinueWith(delegate(Task x) { AggregateException ignored = x.Exception; },
                                CancellationToken.None,
                                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                                TaskScheduler.Default);
                        }
                    }
                }
                catch { }

                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        if (intercepted)
                        {
                            _proxyBanner.Visible = true;
                            _lblState.Text = "⚠ 检测到代理/TUN 拦截 TCP";
                        }
                        else if (notify)
                        {
                            _lblState.Text = "未检测到代理拦截，TCP 连接看起来是直连";
                        }
                    }));
                }
                catch { }
            });
        }

        private void ProxyBanner_Click(object sender, EventArgs e)
        {
            _proxyBanner.Visible = false;
            _lblState.Text = "正在重新检测本机代理…";
            StartProxyDetection(true);
        }

        private void DrainTimer_Tick(object sender, EventArgs e)
        {
            DrainQueue();
        }

        private void Input_DragEnter(object sender, DragEventArgs e)
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy;
        }

        private void Input_DragDrop(object sender, DragEventArgs e)
        {
            string[] files = e.Data.GetData(DataFormats.FileDrop) as string[];
            if (files == null) return;
            StringBuilder sb = new StringBuilder(_input.Text);
            foreach (string f in files)
            {
                try
                {
                    sb.AppendLine();
                    sb.AppendLine(Fmt.ReadTextSmart(f));
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "读取 " + Path.GetFileName(f) + " 失败：" + ex.Message, "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
            _input.Text = sb.ToString();
            _input.SelectionStart = _input.TextLength;
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == (Keys.Control | Keys.Enter) || keyData == Keys.F5)
            {
                StartRun();
                return true;
            }
            if (keyData == Keys.Escape)
            {
                StopRun();
                return true;
            }

            // 主机列表：Ctrl+A 全选 / Ctrl+C 复制（Ctrl+V 交给文本框原生处理：有选区就替换，否则插入到光标处）
            if (_input != null && _input.Focused && !_input.ReadOnly)
            {
                if (keyData == (Keys.Control | Keys.A))
                {
                    _input.SelectAll();
                    return true;
                }
                if (keyData == (Keys.Control | Keys.C))
                {
                    if (_input.SelectionLength > 0)
                    {
                        string selected = _input.SelectedText;
                        if (TrySetClipboard(selected))
                            _lblState.Text = "已复制 " + selected.Length + " 个字符";
                        else
                            _lblState.Text = "复制失败，剪贴板被占用";
                        return true;
                    }
                }
            }

            return base.ProcessCmdKey(ref msg, keyData);
        }

        private Settings ReadSettings()
        {
            Settings s = new Settings();
            s.Port = (int)_port.Value;
            s.Count = (int)_count.Value;
            s.TimeoutMs = (int)_timeout.Value;
            s.IntervalMs = (int)_interval.Value;
            s.Concurrency = (int)_concurrency.Value;
            s.UseTls = _tls.Checked;
            s.Sni = (_sni.Text ?? "").Trim();
            s.Resolve = _radV6.Checked ? ResolveMode.V6 : (_radV4.Checked ? ResolveMode.V4 : ResolveMode.All);
            s.SpeedUrl = (_speedUrl.Text ?? "").Trim();
            s.SpeedSizeMb = (int)_speedSize.Value;
            s.SpeedTimeoutSec = (int)_speedTimeout.Value;
            s.SpeedConcurrency = (int)_speedConcurrency.Value;
            return s;
        }

        private void StartRun()
        {
            if (_running || _resolving) return;

            int port = (int)_port.Value;
            List<HostSpec> hosts = HostParser.Parse(_input.Text, port);
            if (hosts.Count == 0)
            {
                MessageBox.Show(this,
                    "没有解析到有效的主机地址。\n\n请在左侧粘贴 IP 列表（每行一个），支持 IP、IP:端口、域名，也可以直接粘贴 Excel 的 IP 列。",
                    "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Information);
                _input.Focus();
                return;
            }

            Settings s = ReadSettings();
            SaveSettings();

            if (Resolver.NeedsResolve(hosts))
            {
                _resolving = true;
                _btnStart.Enabled = false;
                _lblState.Text = "正在解析域名…";

                List<HostSpec> raw = hosts;
                Task.Run(delegate
                {
                    List<string> notes = new List<string>();
                    List<HostSpec> expanded = null;
                    try
                    {
                        expanded = Resolver.Expand(raw, 5000, s.Resolve, notes);
                    }
                    catch (Exception ex)
                    {
                        notes.Add("✗ 解析失败：" + ex.Message);
                    }

                    try
                    {
                        BeginInvoke(new Action(delegate
                        {
                            _resolving = false;
                            _btnStart.Enabled = true;
                            if (expanded == null || expanded.Count == 0)
                            {
                                _lblState.Text = "域名解析失败，请检查输入";
                                Info(string.Join("\r\n", notes.ToArray()));
                                return;
                            }
                            StartRunCore(expanded, notes);
                        }));
                    }
                    catch { }
                });
                return;
            }

            StartRunCore(hosts, null);
        }

        private void StartRunCore(List<HostSpec> hosts, List<string> resolveNotes)
        {
            if (_running) return;

            Settings s = ReadSettings();

            _results.Clear();
            _rowLookup.Clear();
            _list.Items.Clear();
            _sortColumn = 0;
            _sortAsc = true;
            _list.ListViewItemSorter = new ResultComparer(0, true);
            for (int i = 0; i < _list.Columns.Count; i++) _list.Columns[i].Text = _headers[i];
            _input.SelectionLength = 0;
            _speedMode = false;
            _demoSpeedStarted = false;
            _speedDone = 0;
            _speedOk = 0;
            _speedSum = 0;

            CheckResult junk;
            while (_queue.TryDequeue(out junk)) { }
            SpeedUpdate speedJunk;
            while (_speedQueue.TryDequeue(out speedJunk)) { }

            _total = hosts.Count;
            _okCount = 0;
            _avgSum = 0;
            _elapsed = Stopwatch.StartNew();
            _cts = new CancellationTokenSource();
            CancellationToken token = _cts.Token;
            _running = true;

            SetRunning(true);
            _list.Focus();
            _input.SelectionStart = 0;
            _input.SelectionLength = 0;
            _progress.Maximum = Math.Max(1, _total);
            _progress.Value = 0;
            _progress.Visible = true;
            _lblTotal.Text = "主机 " + _total;
            _lblDone.Text = "完成 0";
            _lblOk.Text = "成功 0";
            _lblFail.Text = "失败 0";
            _lblAvg.Text = "平均 -";
            _lblState.Text = "测试中… 0/" + _total;

            if (resolveNotes != null && resolveNotes.Count > 0)
            {
                StringBuilder summary = new StringBuilder();
                foreach (string note in resolveNotes)
                {
                    if (summary.Length > 0) summary.AppendLine();
                    summary.Append(note);
                }
                _lblState.Text = "已解析为 " + _total + " 个 IP，开始测试…";
                _lastResolveSummary = summary.ToString();
                _lblTotal.ToolTipText = summary.ToString();
            }

            int workerCount = Math.Min(s.Concurrency, hosts.Count);
            int next = -1;
            Task[] workers = new Task[workerCount];

            for (int w = 0; w < workerCount; w++)
            {
                workers[w] = Task.Run(async delegate
                {
                    while (!token.IsCancellationRequested)
                    {
                        int i = Interlocked.Increment(ref next);
                        if (i >= hosts.Count) break;

                        HostSpec spec = hosts[i];
                        CheckResult r;
                        try
                        {
                            r = await TcpChecker.CheckAsync(spec, s, token).ConfigureAwait(false);
                        }
                        catch (Exception ex)
                        {
                            r = new CheckResult();
                            r.Spec = spec;
                            r.Index = spec.Index;
                            r.Sent = s.Count;
                            r.LastError = "错误 " + ex.Message;
                        }
                        _queue.Enqueue(r);
                    }
                });
            }

            _runTask = Task.WhenAll(workers);
            _runTask.ContinueWith(delegate(Task t) { AggregateException ignored = t.Exception; },
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
        }

        private void StopRun()
        {
            if (!_running || _cts == null) return;
            try { _cts.Cancel(); } catch { }
            _btnStop.Enabled = false;
            _lblState.Text = "正在停止…";
        }

        private void DrainQueue()
        {
            if (_speedMode)
            {
                DrainSpeedQueue();
                return;
            }

            if (_running && _runTask != null && _runTask.IsCompleted && _queue.IsEmpty)
            {
                FinishRun();
                return;
            }

            if (_queue.IsEmpty) return;

            _list.BeginUpdate();
            try
            {
                CheckResult r;
                while (_queue.TryDequeue(out r))
                {
                    _results.Add(r);
                    if (r.AnyOk)
                    {
                        _okCount++;
                        _avgSum += r.Avg;
                    }
                    _list.Items.Add(CreateItem(r));
                }
            }
            finally
            {
                _list.EndUpdate();
            }

            if (_sortColumn >= 0) _list.Sort();
            UpdateStatus();
        }

        private void FinishRun()
        {
            if (!_running) return;
            _running = false;
            if (_elapsed != null) _elapsed.Stop();
            if (_cts != null)
            {
                try { _cts.Dispose(); } catch { }
                _cts = null;
            }

            SetRunning(false);
            _progress.Visible = false;

            int done = _results.Count;
            int fail = done - _okCount;
            double seconds = _elapsed != null ? _elapsed.Elapsed.TotalSeconds : 0;

            if (done < _total)
                _lblState.Text = string.Format(CultureInfo.CurrentCulture, "已停止 · {0:0.0}s", seconds);
            else
                _lblState.Text = string.Format(CultureInfo.CurrentCulture, "完成 · {0:0.0}s", seconds);

            _lblFail.Text = "失败 " + fail;
            UpdateStatus();

            if (_demoSpeed && !_demoSpeedStarted)
            {
                _demoSpeedStarted = true;
                try { BeginInvoke(new Action(delegate { StartSpeedTest(); })); }
                catch { }
            }
        }

        private static bool CanSpeed(CheckResult r)
        {
            // TCPing 成功的主机，或者还没做过 TCPing 的主机（直接测速）
            return r.AnyOk || r.Sent == 0;
        }

        private bool EnsureSpeedRows()
        {
            foreach (ListViewItem it in _list.Items)
            {
                if (CanSpeed((CheckResult)it.Tag)) return true;
            }

            List<HostSpec> hosts = HostParser.Parse(_input.Text, (int)_port.Value);
            if (hosts.Count == 0)
            {
                Info("请先在左侧粘贴 IP 列表，或在结果列表里选中要测速的行。");
                _input.Focus();
                return false;
            }

            _results.Clear();
            _rowLookup.Clear();
            _list.Items.Clear();
            _sortColumn = 0;
            _sortAsc = true;
            _list.ListViewItemSorter = new ResultComparer(0, true);
            for (int i = 0; i < _list.Columns.Count; i++) _list.Columns[i].Text = _headers[i];
            _okCount = 0;
            _avgSum = 0;
            _total = hosts.Count;

            _list.BeginUpdate();
            try
            {
                foreach (HostSpec spec in hosts)
                {
                    CheckResult r = new CheckResult();
                    r.Spec = spec;
                    r.Index = spec.Index;
                    _results.Add(r);
                    _list.Items.Add(CreateItem(r));
                }
            }
            finally
            {
                _list.EndUpdate();
            }

            _lblState.Text = "已从左侧列表载入 " + hosts.Count + " 个主机（未做 TCPing），开始测速";
            return true;
        }

        private void StartSpeedTest()
        {
            if (_running) return;

            string url = (_speedUrl.Text ?? "").Trim();
            Uri uri;
            if (url.Length == 0 || !Uri.TryCreate(url, UriKind.Absolute, out uri) ||
                !(string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)))
            {
                MessageBox.Show(this,
                    "测速地址无效。\n请填写完整的 http/https 地址，例如：\n" + DefaultSpeedUrl,
                    "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Information);
                _speedUrl.Focus();
                return;
            }

            // 没有测速目标时，直接用左侧主机列表建表并测速（无需先 TCPing）
            if (!EnsureSpeedRows())
                return;

            List<CheckResult> targets = new List<CheckResult>();
            if (_list.SelectedItems.Count > 0)
            {
                foreach (ListViewItem it in _list.SelectedItems)
                {
                    CheckResult r = (CheckResult)it.Tag;
                    if (CanSpeed(r)) targets.Add(r);
                }
                if (targets.Count == 0)
                {
                    Info("选中的行里没有可测速的主机。");
                    return;
                }
            }
            else
            {
                foreach (ListViewItem it in _list.Items)
                {
                    CheckResult r = (CheckResult)it.Tag;
                    if (CanSpeed(r)) targets.Add(r);
                }
                if (targets.Count == 0)
                {
                    Info("没有可测速的主机，请在左侧粘贴 IP 列表。");
                    return;
                }
            }

            Settings s = ReadSettings();
            SaveSettings();

            foreach (CheckResult r in targets)
            {
                r.SpeedAttempted = false;
                r.Mbps = -1;
                r.SpeedBytes = 0;
                r.SpeedSeconds = 0;
                r.SpeedError = "";
                r.SpeedNote = "";
                r.SpeedAttempts = 0;
                r.SpeedTtfbMs = 0;

                ListViewItem it;
                if (_rowLookup.TryGetValue(r, out it))
                {
                    it.SubItems[10].Text = "-";
                    it.SubItems[11].Text = "-";
                    it.ToolTipText = BuildTooltip(r);
                }
            }

            SpeedUpdate speedJunk;
            while (_speedQueue.TryDequeue(out speedJunk)) { }
            CheckResult tcpJunk;
            while (_queue.TryDequeue(out tcpJunk)) { }

            _speedMode = true;
            _speedDone = 0;
            _speedOk = 0;
            _speedSum = 0;
            _total = targets.Count;
            _elapsed = Stopwatch.StartNew();
            _cts = new CancellationTokenSource();
            CancellationToken token = _cts.Token;
            _running = true;

            SetRunning(true);
            _list.Focus();
            _input.SelectionStart = 0;
            _input.SelectionLength = 0;
            _progress.Maximum = Math.Max(1, _total);
            _progress.Value = 0;
            _progress.Visible = true;
            _lblTotal.Text = "测速 " + _total;
            _lblDone.Text = "完成 0";
            _lblOk.Text = "成功 0";
            _lblFail.Text = "失败 0";
            _lblAvg.Text = "平均 -";
            _lblState.Text = "测速中… 0/" + _total;

            int maxBytes = s.SpeedSizeMb * 1024 * 1024;
            int timeoutMs = s.SpeedTimeoutSec * 1000;
            int workerCount = Math.Min(Math.Max(1, s.SpeedConcurrency), targets.Count);
            if (workerCount > 1)
                _lblState.Text = "测速中… 0/" + _total + "（并发 " + workerCount + " 会互相抢带宽，精准排名请把并发设为 1）";
            int next = -1;
            Task[] workers = new Task[workerCount];

            for (int w = 0; w < workerCount; w++)
            {
                workers[w] = Task.Run(delegate
                {
                    List<int> deferredIndex = new List<int>();
                    List<SpeedSample> deferredSample = new List<SpeedSample>();

                    while (!token.IsCancellationRequested)
                    {
                        int i = Interlocked.Increment(ref next);
                        if (i >= targets.Count) break;

                        SpeedSample sample;
                        try
                        {
                            sample = SpeedTester.Run(url, targets[i].Spec.Host, maxBytes, timeoutMs, token);
                        }
                        catch (Exception ex)
                        {
                            sample = SpeedSample.Fail("错误 " + Fmt.Shorten(ex.Message, 40));
                        }

                        // “限时未下完”的慢样本先留着，等所有 IP 首轮跑完、冷却几秒后再复测，
                        // 避免把被瞬时限速到 1-2 Mbps 的 IP 误判成差 IP。
                        if (sample.Ok && sample.Incomplete)
                        {
                            deferredIndex.Add(i);
                            deferredSample.Add(sample);
                            continue;
                        }

                        SpeedUpdate update = new SpeedUpdate();
                        update.Result = targets[i];
                        update.Sample = sample;
                        _speedQueue.Enqueue(update);
                    }

                    if (deferredIndex.Count > 0)
                    {
                        bool canceled = token.IsCancellationRequested;
                        if (!canceled)
                        {
                            try { canceled = token.WaitHandle.WaitOne(3000); }
                            catch (ObjectDisposedException) { canceled = true; }
                        }
                        for (int j = 0; j < deferredIndex.Count; j++)
                        {
                            int idx = deferredIndex[j];
                            SpeedSample finalSample = deferredSample[j];
                            if (!canceled && !token.IsCancellationRequested)
                            {
                                SpeedSample retry = null;
                                try
                                {
                                    retry = SpeedTester.RunDeferred(url, targets[idx].Spec.Host, maxBytes, timeoutMs, token);
                                }
                                catch { }
                                if (retry != null) finalSample = SpeedTester.Better(finalSample, retry);
                            }
                            else
                            {
                                canceled = true;
                            }

                            SpeedUpdate update = new SpeedUpdate();
                            update.Result = targets[idx];
                            update.Sample = finalSample;
                            _speedQueue.Enqueue(update);
                        }
                    }
                });
            }

            _runTask = Task.WhenAll(workers);
            _runTask.ContinueWith(delegate(Task t) { AggregateException ignored = t.Exception; },
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
        }

        private void DrainSpeedQueue()
        {
            if (_running && _runTask != null && _runTask.IsCompleted && _speedQueue.IsEmpty)
            {
                FinishSpeedRun();
                return;
            }

            if (_speedQueue.IsEmpty) return;

            bool any = false;
            SpeedUpdate update;
            _list.BeginUpdate();
            try
            {
                while (_speedQueue.TryDequeue(out update))
                {
                    ApplySpeedResult(update);
                    _speedDone++;
                    if (update.Sample.Ok)
                    {
                        _speedOk++;
                        _speedSum += update.Sample.Mbps;
                    }
                    any = true;
                }
            }
            finally
            {
                _list.EndUpdate();
            }

            if (!any) return;
            if (_sortColumn == 10 || _sortColumn == 11) _list.Sort();
            UpdateStatus();
        }

        private void ApplySpeedResult(SpeedUpdate update)
        {
            CheckResult r = update.Result;
            r.SpeedAttempted = true;
            if (update.Sample.Ok)
            {
                r.Mbps = update.Sample.Mbps;
                r.SpeedBytes = update.Sample.Bytes;
                r.SpeedSeconds = update.Sample.Seconds;
                r.SpeedError = "";
                r.SpeedNote = update.Sample.Note ?? "";
            }
            else
            {
                r.Mbps = -1;
                r.SpeedBytes = 0;
                r.SpeedSeconds = 0;
                r.SpeedError = update.Sample.Error;
                r.SpeedNote = "";
            }
            r.SpeedAttempts = update.Sample.Attempts;
            r.SpeedTtfbMs = update.Sample.TtfbMs;

            ListViewItem it;
            if (_rowLookup.TryGetValue(r, out it))
            {
                it.SubItems[10].Text = Fmt.SpeedMbpsText(r);
                it.SubItems[11].Text = Fmt.SpeedStatusText(r);
                it.ToolTipText = BuildTooltip(r);
            }
        }

        private void FinishSpeedRun()
        {
            if (!_running) return;
            _running = false;
            if (_elapsed != null) _elapsed.Stop();
            if (_cts != null)
            {
                try { _cts.Dispose(); } catch { }
                _cts = null;
            }

            SetRunning(false);
            _progress.Visible = false;

            int done = _speedDone;
            int fail = done - _speedOk;
            double seconds = _elapsed != null ? _elapsed.Elapsed.TotalSeconds : 0;

            if (done < _total)
                _lblState.Text = string.Format(CultureInfo.CurrentCulture, "测速已停止 · {0:0.0}s", seconds);
            else
                _lblState.Text = string.Format(CultureInfo.CurrentCulture, "测速完成 · {0:0.0}s", seconds);

            _lblFail.Text = "失败 " + fail;
            UpdateStatus();
        }

        private void SetRunning(bool running)
        {
            _running = running;
            _btnStart.Enabled = !running;
            _btnStop.Enabled = running;
            _btnClear.Enabled = !running;
            _btnImport.Enabled = !running;
            _btnPaste.Enabled = !running;
            _btnSpeed.Enabled = !running;
            _btnDns.Enabled = !running;
            _btnUpdate.Enabled = !running;
            _input.ReadOnly = running;
            if (_radAll != null)
            {
                _radAll.Enabled = !running;
                _radV4.Enabled = !running;
                _radV6.Enabled = !running;
            }
            _input.SelectionStart = 0;
            _input.SelectionLength = 0;
        }

        private ListViewItem CreateItem(CheckResult r)
        {
            ListViewItem it = new ListViewItem(r.Index.ToString(CultureInfo.InvariantCulture));
            it.SubItems.Add(r.Spec.Host);
            it.SubItems.Add(r.Spec.Port.ToString(CultureInfo.InvariantCulture));
            it.SubItems.Add(r.Ok.ToString(CultureInfo.InvariantCulture) + "/" + r.Sent.ToString(CultureInfo.InvariantCulture));
            it.SubItems.Add(r.Sent > 0 ? Fmt.Loss(r.Loss) : "-");
            it.SubItems.Add(Fmt.MinText(r));
            it.SubItems.Add(Fmt.AvgText(r));
            it.SubItems.Add(Fmt.MaxText(r));
            it.SubItems.Add(Fmt.LastText(r));
            it.SubItems.Add(Fmt.StatusText(r));
            it.SubItems.Add(Fmt.SpeedMbpsText(r));
            it.SubItems.Add(Fmt.SpeedStatusText(r));
            it.Tag = r;
            _rowLookup[r] = it;

            if (r.Sent == 0)
                it.ForeColor = Color.FromArgb(90, 90, 90);
            else if (r.Ok == 0)
                it.ForeColor = Color.FromArgb(198, 40, 40);
            else if (r.Ok < r.Sent)
                it.ForeColor = Color.FromArgb(190, 105, 0);

            it.ToolTipText = BuildTooltip(r);
            return it;
        }

        private static string BuildTooltip(CheckResult r)
        {
            string tip = r.Spec.DisplayName + " : " + r.Spec.Port + "    成功 " + r.Ok + "/" + r.Sent;
            if (!string.IsNullOrEmpty(r.Spec.Source))
                tip += "\r\n由域名 " + r.Spec.Source + " 解析得到，TLS 握手使用该域名作为 SNI";
            if (r.Ok == 0 && r.LastError != null && r.LastError.Length > 0) tip += "    错误：" + r.LastError;

            if (r.SpeedAttempted)
            {
                if (r.Mbps >= 0)
                {
                    tip += string.Format(CultureInfo.CurrentCulture,
                        "\r\n测速：{0:0.0} Mbps（计量 {1:0.0} MB / {2:0.00} 秒，首字节 {3:0} ms）",
                        r.Mbps, r.SpeedBytes / 1048576.0, r.SpeedSeconds, r.SpeedTtfbMs);
                    if (r.SpeedAttempts > 1)
                        tip += "，共尝试 " + r.SpeedAttempts.ToString(CultureInfo.InvariantCulture) + " 次取最高";
                    if (!string.IsNullOrEmpty(r.SpeedNote))
                        tip += "\r\n" + r.SpeedNote;
                }
                else
                {
                    tip += "\r\n测速失败：" + r.SpeedError;
                    if (r.SpeedAttempts > 1)
                        tip += "（共尝试 " + r.SpeedAttempts.ToString(CultureInfo.InvariantCulture) + " 次）";
                }
            }
            return tip;
        }

        private void UpdateStatus()
        {
            if (_speedMode)
            {
                int speedDone = _speedDone;
                _lblDone.Text = "完成 " + speedDone;
                _lblOk.Text = "成功 " + _speedOk;
                _lblFail.Text = "失败 " + (speedDone - _speedOk);
                _lblAvg.Text = _speedOk > 0
                    ? string.Format(CultureInfo.CurrentCulture, "平均 {0:0.0} Mbps", _speedSum / _speedOk)
                    : "平均 -";

                int maxSpeed = Math.Max(1, _total);
                if (_progress.Maximum != maxSpeed) _progress.Maximum = maxSpeed;
                int valSpeed = Math.Min(speedDone, _progress.Maximum);
                if (_progress.Value != valSpeed) _progress.Value = valSpeed;

                if (_running) _lblState.Text = "测速中… " + speedDone + "/" + _total;
                return;
            }

            _lblDone.Text = "完成 " + _results.Count;
            _lblOk.Text = "成功 " + _okCount;
            _lblFail.Text = "失败 " + (_results.Count - _okCount);
            _lblAvg.Text = _okCount > 0 ? string.Format(CultureInfo.CurrentCulture, "平均 {0:0.0} ms", _avgSum / _okCount) : "平均 -";

            int max = Math.Max(1, _total);
            if (_progress.Maximum != max) _progress.Maximum = max;
            int val = Math.Min(_results.Count, _progress.Maximum);
            if (_progress.Value != val) _progress.Value = val;

            if (_running) _lblState.Text = "测试中… " + _results.Count + "/" + _total;
        }

        private void List_ColumnClick(object sender, ColumnClickEventArgs e)
        {
            if (_list.Items.Count == 0) return;
            if (_sortColumn == e.Column) _sortAsc = !_sortAsc;
            else
            {
                _sortColumn = e.Column;
                _sortAsc = true;
            }

            _list.ListViewItemSorter = new ResultComparer(_sortColumn, _sortAsc);
            _list.Sort();

            for (int i = 0; i < _list.Columns.Count; i++)
            {
                string name = _headers[i];
                if (i == _sortColumn) name += _sortAsc ? " ▲" : " ▼";
                _list.Columns[i].Text = name;
            }
        }

        private sealed class ResultComparer : IComparer
        {
            private readonly int _column;
            private readonly bool _asc;

            public ResultComparer(int column, bool asc)
            {
                _column = column;
                _asc = asc;
            }

            public int Compare(object x, object y)
            {
                CheckResult a = (CheckResult)((ListViewItem)x).Tag;
                CheckResult b = (CheckResult)((ListViewItem)y).Tag;

                if (_column >= 5 && _column <= 8 && (a.Ok == 0 || b.Ok == 0))
                    return MissingLast(a, b, a.Ok == 0, b.Ok == 0);
                if (_column == 10 && (a.Mbps < 0 || b.Mbps < 0))
                    return MissingLast(a, b, a.Mbps < 0, b.Mbps < 0);

                int c = 0;

                switch (_column)
                {
                    case 0: c = a.Index.CompareTo(b.Index); break;
                    case 1: c = string.Compare(a.Spec.Host, b.Spec.Host, StringComparison.OrdinalIgnoreCase); break;
                    case 2: c = a.Spec.Port.CompareTo(b.Spec.Port); break;
                    case 3: c = a.Ok.CompareTo(b.Ok); if (c == 0) c = a.Sent.CompareTo(b.Sent); break;
                    case 4: c = a.Loss.CompareTo(b.Loss); break;
                    case 5: c = a.Min.CompareTo(b.Min); break;
                    case 6: c = a.Avg.CompareTo(b.Avg); break;
                    case 7: c = a.Max.CompareTo(b.Max); break;
                    case 8: c = a.Last.CompareTo(b.Last); break;
                    case 9: c = string.Compare(Fmt.StatusText(a), Fmt.StatusText(b), StringComparison.CurrentCulture); break;
                    case 10: c = a.Mbps.CompareTo(b.Mbps); break;
                    case 11: c = string.Compare(Fmt.SpeedStatusText(a), Fmt.SpeedStatusText(b), StringComparison.CurrentCulture); break;
                }

                if (c == 0) c = a.Index.CompareTo(b.Index);
                return _asc ? c : -c;
            }

            private static int MissingLast(CheckResult a, CheckResult b, bool aMissing, bool bMissing)
            {
                if (aMissing && bMissing) return a.Index.CompareTo(b.Index);
                return aMissing ? 1 : -1;
            }
        }

        private void List_DoubleClick(object sender, EventArgs e)
        {
            if (_list.SelectedItems.Count == 0) return;
            CheckResult r = (CheckResult)_list.SelectedItems[0].Tag;
            CopyAddress(r);
        }

        private void List_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Control && e.KeyCode == Keys.C)
            {
                CopySelectedAddresses();
                e.Handled = true;
                e.SuppressKeyPress = true;
            }
            else if (e.Control && e.KeyCode == Keys.A)
            {
                SelectAllRows();
                e.Handled = true;
                e.SuppressKeyPress = true;
            }
        }

        private string AddressOf(CheckResult r)
        {
            string host = r.Spec.Host;
            if (host.IndexOf(':') >= 0) host = "[" + host + "]";
            return r.Spec.Port == 443 ? host : host + ":" + r.Spec.Port.ToString(CultureInfo.InvariantCulture);
        }

        private void SelectAllRows()
        {
            if (_list.Items.Count == 0) return;
            _list.BeginUpdate();
            try
            {
                foreach (ListViewItem it in _list.Items) it.Selected = true;
            }
            finally { _list.EndUpdate(); }
        }

        private void CopyAddress(CheckResult r)
        {
            if (TrySetClipboard(AddressOf(r)))
                _lblState.Text = "已复制 " + AddressOf(r);
            else
                _lblState.Text = "复制失败，剪贴板被占用";
        }

        private void CopySelectedAddresses()
        {
            if (_list.SelectedItems.Count == 0)
            {
                _lblState.Text = "请先选中要复制的行";
                return;
            }

            StringBuilder sb = new StringBuilder();
            foreach (ListViewItem it in _list.SelectedItems)
            {
                if (sb.Length > 0) sb.AppendLine();
                sb.Append(AddressOf((CheckResult)it.Tag));
            }

            if (TrySetClipboard(sb.ToString()))
                _lblState.Text = "已复制 " + _list.SelectedItems.Count + " 个地址";
        }

        private void CopySuccessHosts()
        {
            if (_results.Count == 0)
            {
                Info("还没有测试结果，请先点“开始测试”。");
                return;
            }

            List<CheckResult> ok = new List<CheckResult>();
            foreach (CheckResult r in _results)
                if (r.AnyOk) ok.Add(r);

            if (ok.Count == 0)
            {
                _lblState.Text = "没有成功的主机";
                return;
            }

            ok.Sort(delegate(CheckResult a, CheckResult b) { return a.Avg.CompareTo(b.Avg); });

            StringBuilder sb = new StringBuilder();
            foreach (CheckResult r in ok)
            {
                if (sb.Length > 0) sb.AppendLine();
                sb.Append(AddressOf(r));
            }

            if (TrySetClipboard(sb.ToString()))
                _lblState.Text = "已复制 " + ok.Count + " 个成功 IP（按平均延迟排序）";
            else
                _lblState.Text = "复制失败，剪贴板被占用";
        }

        private void OpenDnsDialog()
        {
            string initial = FillDnsSource(2);
            if (initial.Length == 0) initial = FillDnsSource(1);
            if (initial.Length == 0) initial = (_input.Text ?? "").Trim();

            string configPath = Path.Combine(Application.StartupPath, "DnsConfig.ini");
            using (DnsForm dlg = new DnsForm(configPath, initial, FillDnsSource))
            {
                dlg.ShowDialog(this);
            }
        }

        private string FillDnsSource(int kind)
        {
            if (kind == 0) return (_input.Text ?? "").Trim();

            List<CheckResult> rows = new List<CheckResult>();
            foreach (ListViewItem it in _list.Items)
            {
                CheckResult r = (CheckResult)it.Tag;
                if (kind == 1 && r.AnyOk) rows.Add(r);
                if (kind == 2 && r.Mbps >= 0) rows.Add(r);
            }

            if (rows.Count == 0) return "";

            if (kind == 1) rows.Sort(delegate(CheckResult a, CheckResult b) { return a.Avg.CompareTo(b.Avg); });
            else rows.Sort(delegate(CheckResult a, CheckResult b) { return b.Mbps.CompareTo(a.Mbps); });

            StringBuilder sb = new StringBuilder();
            foreach (CheckResult r in rows)
            {
                if (sb.Length > 0) sb.AppendLine();
                sb.Append(r.Spec.Host);
            }
            return sb.ToString();
        }

        private void CheckForUpdates()
        {
            if (_checkingUpdate) return;
            _checkingUpdate = true;
            _btnUpdate.Enabled = false;
            _lblState.Text = "正在检查更新…";
            string url = _updateUrl;

            Task.Run(delegate
            {
                string error;
                UpdateInfo info = Updater.FetchUpdateInfo(url, out error);

                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        _checkingUpdate = false;
                        _btnUpdate.Enabled = true;

                        if (error != null)
                        {
                            _lblState.Text = "检查更新失败：" + error;
                            MessageBox.Show(this,
                                "检查更新失败。\n\n" + error + "\n\n提示：更新地址还没配置（GitHub 仓库上线后即可用），或在 BatchTcping.ini 里设置 updateurl=...",
                                "检查更新", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                            return;
                        }

                        if (!Updater.IsNewer(info.Version, AppInfo.Version))
                        {
                            _lblState.Text = "已是最新版本 v" + AppInfo.Version;
                            MessageBox.Show(this, "已是最新版本 v" + AppInfo.Version + "。", "检查更新",
                                MessageBoxButtons.OK, MessageBoxIcon.Information);
                            return;
                        }

                        string msg = "发现新版本 v" + info.Version + "（当前 v" + AppInfo.Version + "）。";
                        if (!string.IsNullOrEmpty(info.Notes)) msg += "\n\n更新说明：\n" + info.Notes;
                        msg += "\n\n是否立即下载更新？";

                        DialogResult dr = MessageBox.Show(this, msg, "检查更新",
                            MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                        if (dr != DialogResult.Yes) { _lblState.Text = "已取消更新"; return; }

                        StartUpdateDownload(info);
                    }));
                }
                catch { _checkingUpdate = false; }
            });
        }

        private void StartUpdateDownload(UpdateInfo info)
        {
            _checkingUpdate = true;
            _btnUpdate.Enabled = false;
            _lblState.Text = "准备下载 v" + info.Version + " …";

            Progress<string> progress = new Progress<string>(delegate(string text)
            {
                _lblState.Text = text;
            });

            Task.Run(delegate
            {
                string error;
                string newFile = Updater.DownloadToTemp(info.Url, progress, CancellationToken.None, out error);

                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        _checkingUpdate = false;
                        _btnUpdate.Enabled = true;

                        if (newFile == null)
                        {
                            _lblState.Text = "下载失败：" + error;
                            MessageBox.Show(this, "下载更新失败。\n\n" + error, "检查更新",
                                MessageBoxButtons.OK, MessageBoxIcon.Error);
                            return;
                        }

                        DialogResult dr = MessageBox.Show(this,
                            "更新已下载完成，程序将关闭并自动替换为新版本后重新启动。\n\n是否继续？",
                            "检查更新", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
                        if (dr != DialogResult.OK)
                        {
                            try { File.Delete(newFile); } catch { }
                            _lblState.Text = "已取消更新";
                            return;
                        }

                        try
                        {
                            Updater.ApplyUpdate(newFile, Application.ExecutablePath);
                            _lblState.Text = "正在更新…";
                            BeginInvoke(new Action(delegate
                            {
                                try { Close(); } catch { }
                                Application.Exit();
                            }));
                        }
                        catch (Exception ex)
                        {
                            _lblState.Text = "更新失败：" + ex.Message;
                            MessageBox.Show(this, "更新失败。\n\n" + ex.Message, "检查更新",
                                MessageBoxButtons.OK, MessageBoxIcon.Error);
                        }
                    }));
                }
                catch { _checkingUpdate = false; }
            });
        }

        private void CopyFastestHosts()
        {
            List<CheckResult> speedOk = new List<CheckResult>();
            foreach (CheckResult r in _results)
                if (r.Mbps >= 0) speedOk.Add(r);

            if (speedOk.Count == 0)
            {
                Info("还没有测速结果。请先点“对成功 IP 批量测速”。");
                return;
            }

            speedOk.Sort(delegate(CheckResult a, CheckResult b) { return b.Mbps.CompareTo(a.Mbps); });

            StringBuilder sb = new StringBuilder();
            foreach (CheckResult r in speedOk)
            {
                if (sb.Length > 0) sb.AppendLine();
                sb.Append(AddressOf(r));
            }

            if (TrySetClipboard(sb.ToString()))
                _lblState.Text = "已复制 " + speedOk.Count + " 个最快 IP（按下载速度排序）";
            else
                _lblState.Text = "复制失败，剪贴板被占用";
        }

        private void CopyTable()
        {
            if (_list.Items.Count == 0)
            {
                Info("还没有测试结果，请先点“开始测试”。");
                return;
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("IP\t端口\t成功/次数\t丢包%\t最小(ms)\t平均(ms)\t最大(ms)\t状态\t测速Mbps\t测速结果");
            foreach (ListViewItem it in _list.Items)
            {
                CheckResult r = (CheckResult)it.Tag;
                sb.Append(Fmt.CsvField(r.Spec.Host)).Append('\t');
                sb.Append(r.Spec.Port.ToString(CultureInfo.InvariantCulture)).Append('\t');
                sb.Append(r.Ok.ToString(CultureInfo.InvariantCulture)).Append('/').Append(r.Sent.ToString(CultureInfo.InvariantCulture)).Append('\t');
                sb.Append(r.Sent > 0 ? Fmt.Loss(r.Loss) : "-").Append('\t');
                sb.Append(Fmt.MinText(r)).Append('\t');
                sb.Append(Fmt.AvgText(r)).Append('\t');
                sb.Append(Fmt.MaxText(r)).Append('\t');
                sb.Append(Fmt.StatusText(r)).Append('\t');
                sb.Append(Fmt.SpeedCsvValue(r)).Append('\t');
                sb.AppendLine(Fmt.SpeedStatusText(r));
            }

            if (TrySetClipboard(sb.ToString()))
                _lblState.Text = "已复制 " + _list.Items.Count + " 行表格，可直接粘贴到 Excel";
        }

        private void ExportCsv()
        {
            if (_list.Items.Count == 0)
            {
                Info("还没有测试结果，请先点“开始测试”。");
                return;
            }

            using (SaveFileDialog dlg = new SaveFileDialog())
            {
                dlg.Title = "导出测试结果";
                dlg.Filter = "CSV 文件 (*.csv)|*.csv|所有文件 (*.*)|*.*";
                dlg.FileName = "tcping_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture) + ".csv";
                if (dlg.ShowDialog(this) != DialogResult.OK) return;

                try
                {
                    StringBuilder sb = new StringBuilder();
                    sb.AppendLine("IP,端口,成功,发送,丢包%,最小ms,平均ms,最大ms,状态,测速Mbps,测速结果");
                    foreach (ListViewItem it in _list.Items)
                    {
                        CheckResult r = (CheckResult)it.Tag;
                        sb.Append(Fmt.CsvField(r.Spec.Host)).Append(',');
                        sb.Append(r.Spec.Port.ToString(CultureInfo.InvariantCulture)).Append(',');
                        sb.Append(r.Ok.ToString(CultureInfo.InvariantCulture)).Append(',');
                        sb.Append(r.Sent.ToString(CultureInfo.InvariantCulture)).Append(',');
                        sb.Append(r.Sent > 0 ? Fmt.Loss(r.Loss) : "-").Append(',');
                        sb.Append(Fmt.MinText(r)).Append(',');
                        sb.Append(Fmt.AvgText(r)).Append(',');
                        sb.Append(Fmt.MaxText(r)).Append(',');
                        sb.Append(Fmt.CsvField(Fmt.StatusText(r))).Append(',');
                        sb.Append(Fmt.SpeedCsvValue(r)).Append(',');
                        sb.AppendLine(Fmt.CsvField(Fmt.SpeedStatusText(r)));
                    }
                    File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
                    _lblState.Text = "已导出 " + Path.GetFileName(dlg.FileName);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "导出失败：" + ex.Message, "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void ImportFile()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Title = "导入 IP 列表";
                dlg.Filter = "文本/CSV (*.txt;*.csv)|*.txt;*.csv|所有文件 (*.*)|*.*";
                dlg.Multiselect = true;
                if (dlg.ShowDialog(this) != DialogResult.OK) return;

                StringBuilder sb = new StringBuilder(_input.Text);
                foreach (string f in dlg.FileNames)
                {
                    try
                    {
                        sb.AppendLine();
                        sb.AppendLine(Fmt.ReadTextSmart(f));
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show(this, "读取 " + Path.GetFileName(f) + " 失败：" + ex.Message, "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
                _input.Text = sb.ToString();
                _input.SelectionStart = _input.TextLength;
                _lblState.Text = "已导入 " + dlg.FileNames.Length + " 个文件";
            }
        }

        /// <summary>标准粘贴：有选区就替换选区，没选区就插入到光标处。</summary>
        private void PasteFromClipboard()
        {
            if (_running) return;
            try
            {
                if (!Clipboard.ContainsText())
                {
                    Info("剪贴板里没有文本。");
                    return;
                }

                _input.Focus();
                _input.Paste();

                int count = HostParser.Parse(_input.Text, (int)_port.Value).Count;
                _lblState.Text = "已粘贴：" + count + " 个主机，按 Ctrl+Enter 开始";
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "读取剪贴板失败：" + ex.Message, "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void ClearAll()
        {
            if (_running) return;
            _input.Clear();
            _list.Items.Clear();
            _results.Clear();
            _rowLookup.Clear();
            _speedMode = false;
            _speedDone = 0;
            _speedOk = 0;
            _speedSum = 0;
            SpeedUpdate speedJunk;
            while (_speedQueue.TryDequeue(out speedJunk)) { }
            _okCount = 0;
            _avgSum = 0;
            _total = 0;
            _sortColumn = -1;
            _list.ListViewItemSorter = null;
            for (int i = 0; i < _list.Columns.Count; i++) _list.Columns[i].Text = _headers[i];
            _lblTotal.Text = "主机 0";
            _lblDone.Text = "完成 0";
            _lblOk.Text = "成功 0";
            _lblFail.Text = "失败 0";
            _lblAvg.Text = "平均 -";
            _lblState.Text = "就绪";
            _progress.Visible = false;
            _progress.Value = 0;
            _input.Focus();
        }

        private void Info(string text)
        {
            MessageBox.Show(this, text, "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private static bool TrySetClipboard(string text)
        {
            for (int i = 0; i < 5; i++)
            {
                try
                {
                    Clipboard.SetText(text);
                    return true;
                }
                catch
                {
                    Thread.Sleep(60);
                }
            }
            return false;
        }

        private void LoadSettings()
        {
            try
            {
                if (!File.Exists(_iniPath)) return;
                string[] lines = File.ReadAllLines(_iniPath);
                foreach (string line in lines)
                {
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = line.Substring(0, eq).Trim().ToLowerInvariant();
                    string val = line.Substring(eq + 1).Trim();

                    if (key == "sni")
                    {
                        _sni.Text = val;
                        continue;
                    }
                    if (key == "speedurl")
                    {
                        _speedUrl.Text = val;
                        continue;
                    }
                    if (key == "updateurl")
                    {
                        if (val.Length > 0) _updateUrl = val;
                        continue;
                    }
                    if (key == "resolve")
                    {
                        string mode = val.ToLowerInvariant();
                        if (mode == "v4" || mode == "4") _radV4.Checked = true;
                        else if (mode == "v6" || mode == "6") _radV6.Checked = true;
                        else _radAll.Checked = true;
                        continue;
                    }
                    if (key == "tls")
                    {
                        _tls.Checked = (val == "1" || string.Equals(val, "true", StringComparison.OrdinalIgnoreCase));
                        continue;
                    }

                    int n;
                    if (!int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out n)) continue;

                    switch (key)
                    {
                        case "port": _port.Value = Clamp(n, 1, 65535); break;
                        case "count": _count.Value = Clamp(n, 1, 20); break;
                        case "timeout": _timeout.Value = Clamp(n, 100, 10000); break;
                        case "interval": _interval.Value = Clamp(n, 0, 5000); break;
                        case "concurrency": _concurrency.Value = Clamp(n, 1, 256); break;
                        case "speedsize": _speedSize.Value = Clamp(n, 1, 100); break;
                        case "speedtimeout": _speedTimeout.Value = Clamp(n, 5, 120); break;
                        case "speedconc": _speedConcurrency.Value = Clamp(n, 1, 8); break;
                    }
                }
            }
            catch { }
        }

        private static decimal Clamp(int value, int min, int max)
        {
            if (value < min) return min;
            if (value > max) return max;
            return value;
        }

        private void SaveSettings()
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("port=" + _port.Value.ToString(CultureInfo.InvariantCulture));
                sb.AppendLine("count=" + _count.Value.ToString(CultureInfo.InvariantCulture));
                sb.AppendLine("timeout=" + _timeout.Value.ToString(CultureInfo.InvariantCulture));
                sb.AppendLine("interval=" + _interval.Value.ToString(CultureInfo.InvariantCulture));
                sb.AppendLine("concurrency=" + _concurrency.Value.ToString(CultureInfo.InvariantCulture));
                sb.AppendLine("tls=" + (_tls.Checked ? "1" : "0"));
                sb.AppendLine("sni=" + (_sni.Text ?? "").Trim());
                sb.AppendLine("resolve=" + (_radV6.Checked ? "v6" : (_radV4.Checked ? "v4" : "all")));
                sb.AppendLine("speedurl=" + (_speedUrl.Text ?? "").Trim());
                sb.AppendLine("speedsize=" + _speedSize.Value.ToString(CultureInfo.InvariantCulture));
                sb.AppendLine("speedtimeout=" + _speedTimeout.Value.ToString(CultureInfo.InvariantCulture));
                sb.AppendLine("speedconc=" + _speedConcurrency.Value.ToString(CultureInfo.InvariantCulture));
                File.WriteAllText(_iniPath, sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            SaveSettings();
            if (_cts != null)
            {
                try { _cts.Cancel(); } catch { }
            }
            base.OnFormClosing(e);
        }
    }

    internal static class Cli
    {
        public static int Run(string[] args)
        {
            Settings s = new Settings();
            string hostsText = null;
            string csvPath = null;
            string speedUrl = null;
            int speedSizeMb = 10;
            int speedTimeoutSec = 20;
            int speedConcurrency = 1;
            List<string> positional = new List<string>();

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                string key = a.ToLowerInvariant();
                try
                {
                    switch (key)
                    {
                        case "-h":
                        case "--help":
                        case "/?":
                            PrintHelp();
                            return 0;
                        case "--port":
                            s.Port = int.Parse(Next(args, ref i), NumberStyles.Integer, CultureInfo.InvariantCulture);
                            break;
                        case "--count":
                            s.Count = int.Parse(Next(args, ref i), NumberStyles.Integer, CultureInfo.InvariantCulture);
                            break;
                        case "--timeout":
                            s.TimeoutMs = int.Parse(Next(args, ref i), NumberStyles.Integer, CultureInfo.InvariantCulture);
                            break;
                        case "--interval":
                            s.IntervalMs = int.Parse(Next(args, ref i), NumberStyles.Integer, CultureInfo.InvariantCulture);
                            break;
                        case "--concurrency":
                            s.Concurrency = int.Parse(Next(args, ref i), NumberStyles.Integer, CultureInfo.InvariantCulture);
                            break;
                        case "--tls":
                            s.UseTls = true;
                            break;
                        case "--sni":
                            s.Sni = Next(args, ref i).Trim();
                            break;
                        case "--resolve":
                            {
                                string mode = Next(args, ref i).Trim().ToLowerInvariant();
                                if (mode == "v4" || mode == "4" || mode == "ipv4") s.Resolve = ResolveMode.V4;
                                else if (mode == "v6" || mode == "6" || mode == "ipv6") s.Resolve = ResolveMode.V6;
                                else if (mode == "all" || mode == "both" || mode == "auto") s.Resolve = ResolveMode.All;
                                else throw new ArgumentException("--resolve 只能是 all / v4 / v6");
                                break;
                            }
                        case "--file":
                            hostsText = Fmt.ReadTextSmart(Next(args, ref i));
                            break;
                        case "--speed-url":
                            speedUrl = Next(args, ref i);
                            break;
                        case "--speed-size":
                            speedSizeMb = int.Parse(Next(args, ref i), NumberStyles.Integer, CultureInfo.InvariantCulture);
                            break;
                        case "--speed-timeout":
                            speedTimeoutSec = int.Parse(Next(args, ref i), NumberStyles.Integer, CultureInfo.InvariantCulture);
                            break;
                        case "--speed-concurrency":
                            speedConcurrency = int.Parse(Next(args, ref i), NumberStyles.Integer, CultureInfo.InvariantCulture);
                            break;
                        case "--hosts":
                            hostsText = Next(args, ref i);
                            break;
                        case "--csv":
                            csvPath = Next(args, ref i);
                            break;
                        default:
                            if (a.StartsWith("-"))
                            {
                                Console.Error.WriteLine("未知参数：" + a);
                                PrintHelp();
                                return 2;
                            }
                            positional.Add(a);
                            break;
                    }
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("参数错误：" + a + " -> " + ex.Message);
                    return 2;
                }
            }

            if (hostsText == null && positional.Count > 0)
            {
                StringBuilder sb = new StringBuilder();
                foreach (string p in positional)
                {
                    if (File.Exists(p)) sb.AppendLine(Fmt.ReadTextSmart(p));
                    else sb.AppendLine(p);
                }
                hostsText = sb.ToString();
            }

            if (string.IsNullOrWhiteSpace(hostsText))
            {
                PrintHelp();
                return 2;
            }

            s.Port = ClampInt(s.Port, 1, 65535);
            s.Count = ClampInt(s.Count, 1, 20);
            s.TimeoutMs = ClampInt(s.TimeoutMs, 100, 10000);
            s.IntervalMs = ClampInt(s.IntervalMs, 0, 5000);
            s.Concurrency = ClampInt(s.Concurrency, 1, 256);
            speedSizeMb = ClampInt(speedSizeMb, 1, 100);
            speedTimeoutSec = ClampInt(speedTimeoutSec, 5, 120);
            speedConcurrency = ClampInt(speedConcurrency, 1, 8);

            Uri speedUri = null;
            if (speedUrl != null)
            {
                if (!Uri.TryCreate(speedUrl, UriKind.Absolute, out speedUri) ||
                    !(string.Equals(speedUri.Scheme, "http", StringComparison.OrdinalIgnoreCase) ||
                      string.Equals(speedUri.Scheme, "https", StringComparison.OrdinalIgnoreCase)))
                {
                    Console.Error.WriteLine("测速地址无效：" + speedUrl);
                    return 2;
                }
            }

            List<HostSpec> hosts = HostParser.Parse(hostsText, s.Port);
            if (hosts.Count == 0)
            {
                Console.Error.WriteLine("没有解析到有效主机。");
                return 2;
            }

            if (Resolver.NeedsResolve(hosts))
            {
                if (s.Resolve == ResolveMode.V4) Console.WriteLine("域名解析：仅 IPv4（A）");
                else if (s.Resolve == ResolveMode.V6) Console.WriteLine("域名解析：仅 IPv6（AAAA）");
                List<string> notes = new List<string>();
                hosts = Resolver.Expand(hosts, 5000, s.Resolve, notes);
                foreach (string note in notes) Console.WriteLine(note);
                if (hosts.Count == 0)
                {
                    Console.Error.WriteLine("域名解析失败，没有可测试的 IP。");
                    return 2;
                }
            }

            if (s.UseTls)
            {
                bool anySource = false;
                foreach (HostSpec spec in hosts)
                {
                    if (!string.IsNullOrEmpty(spec.SniHost)) anySource = true;
                }
                if (anySource)
                    Console.WriteLine("模式：TLS 握手（域名解析出的 IP 用该域名作 SNI，其余用 " +
                        (string.IsNullOrEmpty(s.Sni) ? "目标地址" : s.Sni) + "）");
                else
                    Console.WriteLine("模式：TLS 握手" + (string.IsNullOrEmpty(s.Sni) ? "（SNI 用目标地址）" : "（SNI：" + s.Sni + "）"));
            }

            CheckResult[] results = new CheckResult[hosts.Count];
            int next = -1;
            int done = 0;
            Stopwatch total = Stopwatch.StartNew();
            int workerCount = Math.Min(s.Concurrency, hosts.Count);
            Task[] workers = new Task[workerCount];

            for (int w = 0; w < workerCount; w++)
            {
                workers[w] = Task.Run(async delegate
                {
                    while (true)
                    {
                        int i = Interlocked.Increment(ref next);
                        if (i >= hosts.Count) return;

                        HostSpec spec = hosts[i];
                        CheckResult r;
                        try
                        {
                            r = await TcpChecker.CheckAsync(spec, s, CancellationToken.None).ConfigureAwait(false);
                        }
                        catch (Exception ex)
                        {
                            r = new CheckResult();
                            r.Spec = spec;
                            r.Index = spec.Index;
                            r.Sent = s.Count;
                            r.LastError = "错误 " + ex.Message;
                        }
                        results[i] = r;
                        done = Interlocked.Increment(ref done);
                        if (!Console.IsErrorRedirected && hosts.Count > 20 && (done % 10 == 0 || done == hosts.Count))
                            Console.Error.Write("\r探测中 {0}/{1}", done, hosts.Count);
                    }
                });
            }

            Task.WhenAll(workers).GetAwaiter().GetResult();
            total.Stop();
            if (!Console.IsErrorRedirected && hosts.Count > 20) Console.Error.WriteLine();

            if (speedUrl != null)
            {
                Console.WriteLine(string.Format(CultureInfo.CurrentCulture,
                    "测速开始：{0}（{1} MB，并发 {2}）", speedUrl, speedSizeMb, speedConcurrency));
                RunSpeedTests(results, speedUrl, speedSizeMb, speedTimeoutSec, speedConcurrency);
            }

            PrintTable(results, speedUrl != null);
            Console.WriteLine();
            int fail = 0;
            int okHosts = 0;
            double avgSum = 0;
            for (int i = 0; i < results.Length; i++)
            {
                CheckResult r = results[i];
                if (r == null || !r.AnyOk) fail++;
                else { okHosts++; avgSum += r.Avg; }
            }
            Console.WriteLine(string.Format(CultureInfo.CurrentCulture,
                "共 {0} 个主机：成功 {1}，失败 {2}；用时 {3:0.0} 秒{4}",
                hosts.Count, okHosts, fail, total.Elapsed.TotalSeconds,
                okHosts > 0 ? string.Format(CultureInfo.CurrentCulture, "；成功主机平均延迟 {0:0.0} ms", avgSum / okHosts) : ""));

            if (speedUrl != null)
                PrintSpeedSummary(results);

            if (csvPath != null)
            {
                try
                {
                    WriteCsv(csvPath, results);
                    Console.WriteLine("已导出 CSV：" + Path.GetFullPath(csvPath));
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("导出 CSV 失败：" + ex.Message);
                }
            }

            return fail == 0 ? 0 : 1;
        }

        private static void RunSpeedTests(CheckResult[] results, string url, int sizeMb, int timeoutSec, int concurrency)
        {
            List<CheckResult> targets = new List<CheckResult>();
            for (int i = 0; i < results.Length; i++)
            {
                if (results[i] != null && results[i].AnyOk) targets.Add(results[i]);
            }

            if (targets.Count == 0)
            {
                Console.WriteLine("没有 TCPing 成功的主机，跳过测速。");
                return;
            }

            int maxBytes = sizeMb * 1024 * 1024;
            int timeoutMs = timeoutSec * 1000;
            int next = -1;
            int done = 0;
            int workerCount = Math.Min(Math.Max(1, concurrency), targets.Count);
            Task[] workers = new Task[workerCount];
            SpeedSample[] samples = new SpeedSample[targets.Count];
            Stopwatch sw = Stopwatch.StartNew();

            for (int w = 0; w < workerCount; w++)
            {
                workers[w] = Task.Run(delegate
                {
                    while (true)
                    {
                        int i = Interlocked.Increment(ref next);
                        if (i >= targets.Count) return;

                        SpeedSample sample;
                        try
                        {
                            sample = SpeedTester.Run(url, targets[i].Spec.Host, maxBytes, timeoutMs, CancellationToken.None);
                        }
                        catch (Exception ex)
                        {
                            sample = SpeedSample.Fail("错误 " + Fmt.Shorten(ex.Message, 40));
                        }
                        samples[i] = sample;

                        int d = Interlocked.Increment(ref done);
                        if (!Console.IsErrorRedirected && targets.Count > 5 && (d % 5 == 0 || d == targets.Count))
                            Console.Error.Write("\r测速中 {0}/{1}", d, targets.Count);
                    }
                });
            }

            Task.WhenAll(workers).GetAwaiter().GetResult();
            if (!Console.IsErrorRedirected && targets.Count > 5) Console.Error.WriteLine();

            for (int i = 0; i < targets.Count; i++) ApplySpeedSample(targets[i], samples[i]);

            // 首轮“限时未下完”的慢样本，等全部 IP 跑完并冷却 3 秒后再复测，避免瞬时限速误判。
            List<int> deferred = new List<int>();
            for (int i = 0; i < targets.Count; i++)
            {
                if (samples[i] != null && samples[i].Ok && samples[i].Incomplete) deferred.Add(i);
            }
            if (deferred.Count > 0)
            {
                Console.WriteLine("首轮有 " + deferred.Count.ToString(CultureInfo.InvariantCulture) + " 个限时未下完的样本，冷却 3 秒后复测…");
                Thread.Sleep(3000);
                for (int j = 0; j < deferred.Count; j++)
                {
                    int idx = deferred[j];
                    SpeedSample retry = null;
                    try
                    {
                        retry = SpeedTester.RunDeferred(url, targets[idx].Spec.Host, maxBytes, timeoutMs, CancellationToken.None);
                    }
                    catch { }
                    SpeedSample finalSample = SpeedTester.Better(samples[idx], retry);
                    samples[idx] = finalSample;
                    ApplySpeedSample(targets[idx], finalSample);
                }
            }

            sw.Stop();

            int ok = 0;
            double avg = 0;
            for (int i = 0; i < targets.Count; i++)
            {
                if (targets[i].Mbps >= 0)
                {
                    ok++;
                    avg += targets[i].Mbps;
                }
            }

            Console.WriteLine(string.Format(CultureInfo.CurrentCulture,
                "测速完成：成功 {0}/{1}，用时 {2:0.0} 秒{3}",
                ok, targets.Count, sw.Elapsed.TotalSeconds,
                ok > 0 ? string.Format(CultureInfo.CurrentCulture, "，平均 {0:0.0} Mbps", avg / ok) : ""));
        }

        private static void ApplySpeedSample(CheckResult r, SpeedSample sample)
        {
            if (r == null || sample == null) return;
            r.SpeedAttempted = true;
            if (sample.Ok)
            {
                r.Mbps = sample.Mbps;
                r.SpeedBytes = sample.Bytes;
                r.SpeedSeconds = sample.Seconds;
                r.SpeedError = "";
                r.SpeedNote = sample.Note ?? "";
            }
            else
            {
                r.Mbps = -1;
                r.SpeedBytes = 0;
                r.SpeedSeconds = 0;
                r.SpeedError = sample.Error;
                r.SpeedNote = "";
            }
            r.SpeedAttempts = sample.Attempts;
            r.SpeedTtfbMs = sample.TtfbMs;
        }

        private static void PrintSpeedSummary(CheckResult[] results)
        {
            int ok = 0;
            double best = -1;
            string bestIp = "";
            for (int i = 0; i < results.Length; i++)
            {
                CheckResult r = results[i];
                if (r == null || r.Mbps < 0) continue;
                ok++;
                if (r.Mbps > best)
                {
                    best = r.Mbps;
                    bestIp = r.Spec.Host;
                }
            }

            if (ok > 0)
                Console.WriteLine(string.Format(CultureInfo.CurrentCulture, "最快 IP：{0}（{1:0.0} Mbps）", bestIp, best));
        }

        private static void PrintTable(CheckResult[] results, bool showSpeed)
        {
            string header = Pad("IP", 18) + PadLeft("端口", 6) + "  " + Pad("成功/次数", 10) + Pad("丢包", 7)
                + PadLeft("最小", 8) + PadLeft("平均", 8) + PadLeft("最大", 8) + "  ";
            if (showSpeed) header += PadLeft("测速Mbps", 10) + "  " + Pad("测速结果", 18);
            header += "状态";
            Console.WriteLine(header);

            for (int i = 0; i < results.Length; i++)
            {
                CheckResult r = results[i];
                if (r == null) continue;

                string status = Fmt.StatusText(r);
                Console.Write(Pad(r.Spec.Host, 18));
                Console.Write(PadLeft(r.Spec.Port.ToString(CultureInfo.InvariantCulture), 6));
                Console.Write("  ");
                Console.Write(Pad(r.Ok.ToString(CultureInfo.InvariantCulture) + "/" + r.Sent.ToString(CultureInfo.InvariantCulture), 10));
                Console.Write(Pad(r.Sent > 0 ? Fmt.Loss(r.Loss) : "-", 7));
                Console.Write(PadLeft(Fmt.MinText(r), 8));
                Console.Write(PadLeft(Fmt.AvgText(r), 8));
                Console.Write(PadLeft(Fmt.MaxText(r), 8));
                Console.Write("  ");
                if (showSpeed)
                {
                    Console.Write(PadLeft(Fmt.SpeedMbpsText(r), 10));
                    Console.Write("  ");
                    Console.Write(Pad(Fmt.SpeedStatusText(r), 18));
                }

                bool useColor = !Console.IsOutputRedirected;
                if (useColor)
                {
                    if (r.Ok == 0) Console.ForegroundColor = ConsoleColor.Red;
                    else if (r.Ok < r.Sent) Console.ForegroundColor = ConsoleColor.Yellow;
                    else Console.ForegroundColor = ConsoleColor.Green;
                }
                Console.WriteLine(status);
                if (useColor) Console.ResetColor();
            }
        }

        private static void WriteCsv(string path, CheckResult[] results)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("IP,端口,成功,发送,丢包%,最小ms,平均ms,最大ms,状态,测速Mbps,测速结果");
            for (int i = 0; i < results.Length; i++)
            {
                CheckResult r = results[i];
                if (r == null) continue;
                sb.Append(Fmt.CsvField(r.Spec.Host)).Append(',');
                sb.Append(r.Spec.Port.ToString(CultureInfo.InvariantCulture)).Append(',');
                sb.Append(r.Ok.ToString(CultureInfo.InvariantCulture)).Append(',');
                sb.Append(r.Sent.ToString(CultureInfo.InvariantCulture)).Append(',');
                sb.Append(r.Sent > 0 ? Fmt.Loss(r.Loss) : "-").Append(',');
                sb.Append(Fmt.MinText(r)).Append(',');
                sb.Append(Fmt.AvgText(r)).Append(',');
                sb.Append(Fmt.MaxText(r)).Append(',');
                sb.Append(Fmt.CsvField(Fmt.StatusText(r))).Append(',');
                sb.Append(Fmt.SpeedCsvValue(r)).Append(',');
                sb.AppendLine(Fmt.CsvField(Fmt.SpeedStatusText(r)));
            }
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
        }

        private static string Next(string[] args, ref int i)
        {
            if (i + 1 >= args.Length) throw new ArgumentException("缺少参数值");
            string value = args[i + 1];
            if (value.Length == 0 || value.StartsWith("--", StringComparison.Ordinal))
                throw new ArgumentException("缺少参数值");
            i++;
            return value;
        }

        private static string Pad(string s, int width)
        {
            int w = DisplayWidth(s);
            if (w >= width) return s;
            return s + new string(' ', width - w);
        }

        private static string PadLeft(string s, int width)
        {
            int w = DisplayWidth(s);
            if (w >= width) return s;
            return new string(' ', width - w) + s;
        }

        private static int DisplayWidth(string s)
        {
            int w = 0;
            foreach (char c in s) w += c >= 0x2E80 ? 2 : 1;
            return w;
        }

        private static int ClampInt(int v, int min, int max)
        {
            if (v < min) return min;
            if (v > max) return max;
            return v;
        }

        private static void PrintHelp()
        {
            Console.WriteLine("批量 TCPing 工具 v" + AppInfo.Version + " - 命令行版");
            Console.WriteLine();
            Console.WriteLine("用法：");
            Console.WriteLine("  tcping-cli.exe [选项] <IP/主机...>");
            Console.WriteLine("  tcping-cli.exe --file 列表.txt [选项]");
            Console.WriteLine();
            Console.WriteLine("选项：");
            Console.WriteLine("  --port 443        默认端口（默认 443）");
            Console.WriteLine("  --count 4         每个主机探测次数（1-20，默认 4）");
            Console.WriteLine("  --timeout 1000    单次连接超时毫秒（100-10000，默认 1000）");
            Console.WriteLine("  --interval 100    两次探测之间的间隔毫秒（默认 100）");
            Console.WriteLine("  --concurrency 32  并发探测的主机数（1-256，默认 32）");
            Console.WriteLine("  --tls             使用 TLS 握手测速（可穿透本地 TUN 假连接）");
            Console.WriteLine("  --sni 域名        TLS 模式使用的 SNI（默认 cloudflare.com）");
            Console.WriteLine("  --resolve all     域名解析：all=全部 / v4=仅 A / v6=仅 AAAA（默认 all）");
            Console.WriteLine("  --speed-url URL   启用下载测速（只测 TCPing 成功的主机）");
            Console.WriteLine("  --speed-size 10   每个 IP 最多下载多少 MB（1-100，默认 10）");
            Console.WriteLine("  --speed-timeout 20 单个 IP 测速超时秒数（5-120，默认 20）");
            Console.WriteLine("  --speed-concurrency 1 测速并发（1-8，默认 1；冲排名请保持 1，>1 会互抢带宽仅适合粗筛）");
            Console.WriteLine("  --csv 结果.csv    同时导出 CSV");
            Console.WriteLine("  -h, --help        显示帮助");
            Console.WriteLine();
            Console.WriteLine("示例：");
            Console.WriteLine("  tcping-cli.exe 1.1.1.1 8.8.8.8 --port 443");
            Console.WriteLine("  tcping-cli.exe --file ips.txt --count 5 --csv result.csv");
            Console.WriteLine("  tcping-cli.exe --file ips.txt --speed-url https://speed.cloudflare.com/__down?bytes=10000000");
            Console.WriteLine();
            Console.WriteLine("测速说明：");
            Console.WriteLine("  测速会连接每个 IP 的 443（按测速地址的端口），用 SNI/Host=测速地址域名下载数据；");
            Console.WriteLine("  吞吐量取首字节之后的稳态区间（跳过前 300ms 慢启动）；停滞/断开会重试，限时未下完的慢样本会换连接复测并取最高；");
            Console.WriteLine("  若开着 Clash TUN / 全局代理，测到的是代理链路速度，测直连请先关闭 TUN。");
            Console.WriteLine();
            Console.WriteLine("退出码：0 = 全部成功，1 = 有失败主机，2 = 参数或输入错误");
        }
    }

    internal static class Program
    {
#if CLI
        [STAThread]
        private static int Main(string[] args)
        {
            try { Console.OutputEncoding = Encoding.UTF8; } catch { }
            return Cli.Run(args);
        }
#else
        [STAThread]
        private static void Main(string[] args)
        {
            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += OnThreadException;
                Application.Run(new MainForm(args));
            }
            catch (Exception ex)
            {
                LogCrash(ex);
                MessageBox.Show("程序启动失败：" + ex.Message, "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private static void OnThreadException(object sender, ThreadExceptionEventArgs e)
        {
            LogCrash(e.Exception);
            MessageBox.Show("发生错误：" + e.Exception.Message, "批量 TCPing", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        private static void LogCrash(Exception ex)
        {
            try
            {
                File.WriteAllText(Path.Combine(Application.StartupPath, "crash.log"),
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\r\n" + ex.ToString(),
                    new UTF8Encoding(true));
            }
            catch { }
        }
#endif
    }
}
