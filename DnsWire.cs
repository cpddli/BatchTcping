using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace BatchTcping
{
    internal static class DnsRecordTypes
    {
        public const int A = 1;
        public const int NS = 2;
        public const int CNAME = 5;
        public const int SOA = 6;
        public const int AAAA = 28;
        public const int OPT = 41;
    }

    internal sealed class DnsWireRecord
    {
        public string Name = "";
        public int Type;
        public int Class;
        public uint Ttl;
        public IPAddress Address;   // A / AAAA
        public string Target = "";  // CNAME / NS
    }

    internal sealed class DnsWireMessage
    {
        public int Id;
        public int Flags;
        public bool Truncated;
        public bool Authoritative;
        public List<DnsWireRecord> Answers = new List<DnsWireRecord>();
        public List<DnsWireRecord> Authorities = new List<DnsWireRecord>();
        public List<DnsWireRecord> Additionals = new List<DnsWireRecord>();

        public int RCode
        {
            get { return Flags & 0x0F; }
        }

        /// <summary>
        /// 解析 DNS 响应报文（RFC 1035）。只解析本工具用得到的字段：
        /// 头部标志、Answer / Authority / Additional 里的 A、AAAA、CNAME、NS。
        /// </summary>
        public static DnsWireMessage Parse(byte[] buf)
        {
            if (buf == null || buf.Length < 12) throw new FormatException("DNS 响应过短");

            DnsWireMessage msg = new DnsWireMessage();
            msg.Id = ReadU16(buf, 0);
            msg.Flags = ReadU16(buf, 2);
            msg.Truncated = (msg.Flags & 0x0200) != 0;
            msg.Authoritative = (msg.Flags & 0x0400) != 0;

            int qd = ReadU16(buf, 4);
            int an = ReadU16(buf, 6);
            int ns = ReadU16(buf, 8);
            int ar = ReadU16(buf, 10);
            if (an + ns + ar > 4096) throw new FormatException("DNS 响应记录数异常");

            int offset = 12;
            for (int i = 0; i < qd; i++)
            {
                string qname;
                offset = ReadName(buf, offset, out qname);
                if (offset + 4 > buf.Length) throw new FormatException("DNS 问题区不完整");
                offset += 4;
            }

            for (int i = 0; i < an; i++) msg.Answers.Add(ReadRecord(buf, ref offset));
            for (int i = 0; i < ns; i++) msg.Authorities.Add(ReadRecord(buf, ref offset));
            for (int i = 0; i < ar; i++) msg.Additionals.Add(ReadRecord(buf, ref offset));
            return msg;
        }

        private static DnsWireRecord ReadRecord(byte[] buf, ref int offset)
        {
            string name;
            offset = ReadName(buf, offset, out name);
            if (offset + 10 > buf.Length) throw new FormatException("DNS 资源记录不完整");

            DnsWireRecord rec = new DnsWireRecord();
            rec.Name = name;
            rec.Type = ReadU16(buf, offset);
            rec.Class = ReadU16(buf, offset + 2);
            rec.Ttl = ReadU32(buf, offset + 4);
            int rdlen = ReadU16(buf, offset + 8);
            int dataStart = offset + 10;
            if (dataStart + rdlen > buf.Length) throw new FormatException("DNS 记录数据越界");

            if (rec.Type == DnsRecordTypes.A && rdlen == 4)
            {
                byte[] address = new byte[4];
                Array.Copy(buf, dataStart, address, 0, 4);
                rec.Address = new IPAddress(address);
            }
            else if (rec.Type == DnsRecordTypes.AAAA && rdlen == 16)
            {
                byte[] address = new byte[16];
                Array.Copy(buf, dataStart, address, 0, 16);
                rec.Address = new IPAddress(address);
            }
            else if (rec.Type == DnsRecordTypes.CNAME || rec.Type == DnsRecordTypes.NS)
            {
                string target;
                ReadName(buf, dataStart, out target);
                rec.Target = target;
            }

            offset = dataStart + rdlen;
            return rec;
        }

        private static int ReadName(byte[] buf, int offset, out string name)
        {
            StringBuilder sb = new StringBuilder();
            int pos = offset;
            int next = -1;
            int jumps = 0;
            int total = 0;

            while (true)
            {
                if (pos < 0 || pos >= buf.Length) throw new FormatException("DNS 名称越界");
                int len = buf[pos];
                if (len == 0)
                {
                    pos++;
                    if (next < 0) next = pos;
                    break;
                }
                if ((len & 0xC0) == 0xC0)
                {
                    if (pos + 1 >= buf.Length) throw new FormatException("DNS 压缩指针不完整");
                    int pointer = ((len & 0x3F) << 8) | buf[pos + 1];
                    if (next < 0) next = pos + 2;
                    pos = pointer;
                    jumps++;
                    if (jumps > 64) throw new FormatException("DNS 名称压缩指针循环");
                    continue;
                }
                if ((len & 0xC0) != 0) throw new FormatException("不支持的 DNS 标签类型");

                pos++;
                if (pos + len > buf.Length) throw new FormatException("DNS 标签越界");
                total += len + 1;
                if (total > 255) throw new FormatException("DNS 名称过长");
                if (sb.Length > 0) sb.Append('.');
                sb.Append(Encoding.ASCII.GetString(buf, pos, len));
                pos += len;
            }

            name = sb.ToString();
            return next;
        }

        private static int ReadU16(byte[] buf, int offset)
        {
            return (buf[offset] << 8) | buf[offset + 1];
        }

        private static uint ReadU32(byte[] buf, int offset)
        {
            return ((uint)buf[offset] << 24) | ((uint)buf[offset + 1] << 16) |
                ((uint)buf[offset + 2] << 8) | buf[offset + 3];
        }
    }

    /// <summary>
    /// 直接向域名的权威 DNS 服务器发查询（TCP 53）。
    /// 公共递归 DoH 对同一域名有几十条记录时可能只返回一部分（甚至 SERVFAIL），
    /// 而权威服务器的 TCP 响应会带完整 RRset，不受 UDP 截断影响。
    /// </summary>
    internal static class DnsWireClient
    {
        private const int DnsPort = 53;
        private const int UdpPayloadSize = 1232;
        private static int _nextId = new Random().Next(1, 65535);

        public static DnsWireMessage QueryTcp(IPAddress server, string host, int queryType, int timeoutMs)
        {
            if (server == null) throw new ArgumentNullException("server");
            if (timeoutMs < 100) timeoutMs = 100;

            int id = Interlocked.Increment(ref _nextId) & 0xFFFF;
            if (id == 0) id = 1;
            byte[] query = BuildQuery(host, queryType, id);
            Stopwatch watch = Stopwatch.StartNew();

            using (TcpClient client = new TcpClient(server.AddressFamily))
            {
                client.NoDelay = true;
                IAsyncResult ar = client.BeginConnect(server, DnsPort, null, null);
                int wait = Remaining(watch, timeoutMs);
                if (!ar.AsyncWaitHandle.WaitOne(wait))
                {
                    try { client.Close(); } catch { }
                    throw new TimeoutException("连接权威 DNS 超时");
                }
                client.EndConnect(ar);

                using (NetworkStream stream = client.GetStream())
                {
                    int remain = Remaining(watch, timeoutMs);
                    stream.ReadTimeout = remain;
                    stream.WriteTimeout = remain;

                    byte[] prefix = new byte[2];
                    prefix[0] = (byte)((query.Length >> 8) & 0xFF);
                    prefix[1] = (byte)(query.Length & 0xFF);
                    stream.Write(prefix, 0, 2);
                    stream.Write(query, 0, query.Length);
                    stream.Flush();

                    byte[] lenBuf = ReadExact(stream, 2);
                    int respLen = (lenBuf[0] << 8) | lenBuf[1];
                    if (respLen < 12) throw new IOException("DNS 响应长度无效");

                    remain = Remaining(watch, timeoutMs);
                    stream.ReadTimeout = remain;
                    byte[] resp = ReadExact(stream, respLen);
                    DnsWireMessage msg = DnsWireMessage.Parse(resp);
                    if (msg.Id != id) throw new IOException("DNS 响应 ID 不匹配");
                    return msg;
                }
            }
        }

        private static int Remaining(Stopwatch watch, int timeoutMs)
        {
            int remain = timeoutMs - (int)watch.ElapsedMilliseconds;
            if (remain <= 0) throw new TimeoutException("查询权威 DNS 超时");
            return remain;
        }

        private static byte[] ReadExact(Stream stream, int count)
        {
            byte[] buf = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int n = stream.Read(buf, offset, count - offset);
                if (n <= 0) throw new IOException("权威 DNS 提前关闭连接");
                offset += n;
            }
            return buf;
        }

        /// <summary>构造一个标准查询（RD=0，带 EDNS0 OPT 记录）。</summary>
        private static byte[] BuildQuery(string host, int queryType, int id)
        {
            string name = (host ?? "").Trim().TrimEnd('.');
            if (name.Length == 0) throw new FormatException("域名为空");
            try { name = new IdnMapping().GetAscii(name); }
            catch { }

            byte[] qname = EncodeName(name);
            // 12 字节头部 + QNAME + QTYPE/QCLASS(4) + OPT(11)
            byte[] packet = new byte[12 + qname.Length + 4 + 11];
            WriteU16(packet, 0, id);
            WriteU16(packet, 2, 0x0000); // 标准查询，RD=0：询问权威服务器本身
            WriteU16(packet, 4, 1);      // QDCOUNT
            WriteU16(packet, 10, 1);     // ARCOUNT = 1 (OPT)
            Array.Copy(qname, 0, packet, 12, qname.Length);

            int offset = 12 + qname.Length;
            WriteU16(packet, offset, queryType);
            WriteU16(packet, offset + 2, 1); // IN
            offset += 4;

            packet[offset] = 0;                               // root
            WriteU16(packet, offset + 1, DnsRecordTypes.OPT); // TYPE
            WriteU16(packet, offset + 3, UdpPayloadSize);     // CLASS = UDP 负载大小
            // TTL 4 字节全 0：扩展 RCODE / EDNS 版本 / flags
            WriteU16(packet, offset + 9, 0);                  // RDLENGTH
            return packet;
        }

        private static byte[] EncodeName(string name)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                string[] labels = name.Split('.');
                foreach (string label in labels)
                {
                    if (label.Length == 0) continue;
                    byte[] bytes = Encoding.ASCII.GetBytes(label);
                    if (bytes.Length > 63) throw new FormatException("DNS 标签超过 63 字节");
                    ms.WriteByte((byte)bytes.Length);
                    ms.Write(bytes, 0, bytes.Length);
                }
                ms.WriteByte(0);
                if (ms.Length > 255) throw new FormatException("域名超过 255 字节");
                return ms.ToArray();
            }
        }

        private static void WriteU16(byte[] buf, int offset, int value)
        {
            buf[offset] = (byte)((value >> 8) & 0xFF);
            buf[offset + 1] = (byte)(value & 0xFF);
        }
    }
}
