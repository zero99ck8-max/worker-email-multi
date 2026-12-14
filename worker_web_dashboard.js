/**
 * Cloudflare Mail Hub — Bản 100% Pure JS (Zero-Dependency)
 * Hỗ trợ song song CẢ 2 đường nhận mail Catch-all vào chung 1 D1 Database:
 *   1. Cloudflare Email Routing (hàm email() trực tiếp khi domain trỏ NS về Cloudflare)
 *   2. Webhook POST /inbound?token=INBOUND_KEY (nhận JSON từ ForwardEmail.net hoặc raw MIME,
 *      KHÔNG cần đổi Nameserver về Cloudflare — chỉ cần thêm MX + TXT trên DNS gốc, chạy sau 30s!)
 *
 * Cấu hình Variables and Secrets trong Worker -> Settings trên Cloudflare Dashboard:
 *   - API_KEY     : Khóa bí mật để server của bạn gọi GET /otp, /new, /mail (quyền ĐỌC/XÓA)
 *   - INBOUND_KEY : Khóa phụ chỉ dùng cho link DNS TXT forward-email=.../inbound?token=INBOUND_KEY
 *                   (chỉ có quyền GHI thư mới vào D1, KHÔNG có quyền đọc /otp nên lộ trên DNS vẫn an toàn!)
 *   - DOMAINS     : Danh sách domain cách nhau dấu phẩy (vd: kingone.dpdns.org)
 */

const MAX_BODY_CHARS = 64000;
const MAX_WAIT_SEC = 25;
const POLL_STEP_MS = 2000;
const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, X-API-Key, Content-Type",
};

let schemaInitialized = false;

async function ensureSchema(db) {
  if (!db) {
    throw new Error("Missing D1 binding 'DB'. Go to Worker -> Settings -> Bindings -> Add D1 database named 'DB'.");
  }
  if (schemaInitialized) return;
  await db.batch([
    db.prepare(
      `CREATE TABLE IF NOT EXISTS emails (
        id TEXT PRIMARY KEY,
        recipient TEXT NOT NULL,
        domain TEXT NOT NULL,
        sender TEXT NOT NULL,
        sender_name TEXT DEFAULT '',
        subject TEXT DEFAULT '',
        otp TEXT,
        verify_link TEXT,
        links_json TEXT DEFAULT '[]',
        text_body TEXT DEFAULT '',
        html_body TEXT DEFAULT '',
        is_read INTEGER NOT NULL DEFAULT 0,
        received_at INTEGER NOT NULL
      )`
    ),
    db.prepare(
      `CREATE INDEX IF NOT EXISTS idx_emails_recipient_unread_time
       ON emails (recipient, is_read, received_at DESC)`
    ),
    db.prepare(
      `CREATE INDEX IF NOT EXISTS idx_emails_domain_time
       ON emails (domain, received_at DESC)`
    ),
    db.prepare(
      `CREATE INDEX IF NOT EXISTS idx_emails_received_at
       ON emails (received_at)`
    ),
  ]);
  schemaInitialized = true;
}

// ==================== PURE-JS MIME PARSER (NO NPM REQUIRED) ====================

function getTextDecoder(charset = "utf-8") {
  const clean = charset.trim().replace(/^["']|["']$/g, "").toLowerCase();
  try {
    return new TextDecoder(clean || "utf-8", { fatal: false });
  } catch {
    return new TextDecoder("utf-8", { fatal: false });
  }
}

function decodeBase64Bytes(b64Str) {
  const cleaned = b64Str.replace(/[^A-Za-z0-9+/=]/g, "");
  try {
    const bin = atob(cleaned);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  } catch {
    return new TextEncoder().encode(b64Str);
  }
}

function decodeQuotedPrintableBytes(qpStr, isHeader = false) {
  const normalized = isHeader
    ? qpStr.replace(/_/g, " ")
    : qpStr.replace(/=[ \t]*\r?\n/g, "");
  const bytes = [];
  for (let i = 0; i < normalized.length; i++) {
    if (
      normalized[i] === "=" &&
      i + 2 < normalized.length &&
      /^[0-9A-Fa-f]{2}$/.test(normalized.slice(i + 1, i + 3))
    ) {
      bytes.push(parseInt(normalized.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(normalized.charCodeAt(i) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

export function decodeMimeWords(str = "") {
  if (!str.includes("=?")) return str.trim();
  const joined = str.replace(/\?=\s+=\?/g, "?==?");
  return joined
    .replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, charset, enc, text) => {
      const decoder = getTextDecoder(charset);
      if (enc.toUpperCase() === "B") {
        return decoder.decode(decodeBase64Bytes(text));
      }
      return decoder.decode(decodeQuotedPrintableBytes(text, true));
    })
    .trim();
}

function parseHeaders(headerBlock) {
  const unfolded = headerBlock.replace(/\r?\n[ \t]+/g, " ");
  const headers = {};
  for (const line of unfolded.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx > 0) {
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      headers[key] = headers[key] ? `${headers[key]}, ${val}` : val;
    }
  }
  return headers;
}

function extractParam(headerVal = "", paramName = "") {
  const regex = new RegExp(`${paramName}\\s*=\\s*(?:"([^"]+)"|'([^']+)'|([^;\\s]+))`, "i");
  const m = headerVal.match(regex);
  return m ? (m[1] || m[2] || m[3] || "").trim() : "";
}

function parseFromHeader(rawFrom = "") {
  const decoded = decodeMimeWords(rawFrom);
  const angle = decoded.match(/^(.*?)<\s*([^>]+)\s*>/);
  if (angle) {
    return {
      name: angle[1].trim().replace(/^["']|["']$/g, ""),
      address: angle[2].trim().toLowerCase(),
    };
  }
  const emailMatch = decoded.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
  return {
    name: "",
    address: emailMatch ? emailMatch[0].toLowerCase() : decoded.toLowerCase(),
  };
}

function decodeBodyPart(rawBodyLatin1, transferEncoding = "", charset = "utf-8") {
  const enc = transferEncoding.trim().toLowerCase();
  const decoder = getTextDecoder(charset);
  if (enc === "base64") {
    return decoder.decode(decodeBase64Bytes(rawBodyLatin1));
  }
  if (enc === "quoted-printable") {
    return decoder.decode(decodeQuotedPrintableBytes(rawBodyLatin1, false));
  }
  const bytes = new Uint8Array(rawBodyLatin1.length);
  for (let i = 0; i < rawBodyLatin1.length; i++) {
    bytes[i] = rawBodyLatin1.charCodeAt(i) & 0xff;
  }
  return decoder.decode(bytes);
}

function parseMimeEntity(rawLatin1, depth = 0) {
  if (depth > 8) return { headers: {}, text: "", html: "" };

  let sepIdx = rawLatin1.indexOf("\r\n\r\n");
  let sepLen = 4;
  const lfIdx = rawLatin1.indexOf("\n\n");
  if (sepIdx === -1 || (lfIdx !== -1 && lfIdx < sepIdx)) {
    sepIdx = lfIdx;
    sepLen = 2;
  }

  if (sepIdx === -1) {
    return { headers: {}, text: decodeBodyPart(rawLatin1), html: "" };
  }

  const headers = parseHeaders(rawLatin1.slice(0, sepIdx));
  const bodyRaw = rawLatin1.slice(sepIdx + sepLen);
  const contentType = (headers["content-type"] || "text/plain").toLowerCase();
  const transferEnc = headers["content-transfer-encoding"] || "";
  const charset = extractParam(headers["content-type"] || "", "charset") || "utf-8";

  if (contentType.includes("multipart/")) {
    const boundary = extractParam(headers["content-type"] || "", "boundary");
    if (boundary) {
      const delim = `--${boundary}`;
      const segments = bodyRaw.split(delim);
      const texts = [];
      const htmls = [];
      for (let i = 1; i < segments.length; i++) {
        const seg = segments[i];
        if (seg.startsWith("--")) break;
        const trimmedSeg = seg.replace(/^\r?\n/, "").replace(/\r?\n$/, "");
        const child = parseMimeEntity(trimmedSeg, depth + 1);
        if (child.text) texts.push(child.text);
        if (child.html) htmls.push(child.html);
      }
      return {
        headers,
        text: texts.join("\n").trim(),
        html: htmls.join("\n").trim(),
      };
    }
  }

  const disp = (headers["content-disposition"] || "").toLowerCase();
  if (disp.startsWith("attachment")) {
    return { headers, text: "", html: "" };
  }

  const decoded = decodeBodyPart(bodyRaw, transferEnc, charset);
  if (contentType.includes("text/html")) {
    return { headers, text: "", html: decoded };
  }
  if (contentType.includes("text/plain") || !contentType.includes("/")) {
    return { headers, text: decoded, html: "" };
  }
  return { headers, text: "", html: "" };
}

export async function parseRawEmail(rawInput) {
  let bytes;
  if (rawInput instanceof Uint8Array) {
    bytes = rawInput;
  } else if (rawInput instanceof ArrayBuffer) {
    bytes = new Uint8Array(rawInput);
  } else if (typeof rawInput === "string") {
    bytes = new TextEncoder().encode(rawInput);
  } else {
    const ab = await new Response(rawInput).arrayBuffer();
    bytes = new Uint8Array(ab);
  }

  let rawLatin1 = "";
  const chunkSize = 32768;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    rawLatin1 += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }

  const entity = parseMimeEntity(rawLatin1, 0);
  const subject = decodeMimeWords(entity.headers["subject"] || "");
  const from = parseFromHeader(entity.headers["from"] || "");
  const to = parseFromHeader(entity.headers["to"] || "");
  return {
    subject,
    from,
    to,
    text: entity.text,
    html: entity.html,
  };
}

// ==================== OTP, LINK & AUTH HELPERS ====================

function jsonResponse(payload, status = 200) {
  return Response.json(payload, { status, headers: CORS_HEADERS });
}

function textResponse(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      ...CORS_HEADERS,
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
}

function constantTimeEqual(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  if (
    typeof crypto !== "undefined" &&
    typeof crypto.subtle?.timingSafeEqual === "function"
  ) {
    return crypto.subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function extractRequestToken(request, url) {
  const bearer = request.headers.get("Authorization") || "";
  const headerToken = bearer.startsWith("Bearer ")
    ? bearer.slice(7).trim()
    : (request.headers.get("X-API-Key") || "").trim();
  return (
    headerToken ||
    (url.searchParams.get("key") || url.searchParams.get("token") || "").trim()
  );
}

function matchSecret(provided, expected) {
  if (!provided || !expected) return false;
  const enc = new TextEncoder();
  return constantTimeEqual(enc.encode(provided), enc.encode(String(expected)));
}

export function isAuthorized(request, url, expectedKey) {
  return matchSecret(extractRequestToken(request, url), expectedKey);
}

export function isInboundAuthorized(request, url, env) {
  const token = extractRequestToken(request, url);
  if (env.INBOUND_KEY && matchSecret(token, env.INBOUND_KEY)) return true;
  if (env.API_KEY && matchSecret(token, env.API_KEY)) return true;
  return false;
}

export function normalizeSince(rawSince) {
  if (!rawSince) return 0;
  const num = Number(rawSince);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return num < 1e11 ? Math.floor(num * 1000) : Math.floor(num);
}

function decodeHtmlEntities(str = "") {
  return str
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(Number(dec)));
}

export function stripHtml(html = "") {
  return decodeHtmlEntities(
    html
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<!--[\s\S]*?-->/g, " ")
      .replace(/<br\s*\/?>/gi, "\n")
      .replace(/<\/(?:p|div|tr|li|h[1-6])>/gi, "\n")
      .replace(/<[^>]+>/g, " ")
  )
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function extractOtp(subject = "", text = "") {
  const combined = `${subject}\n${text}`;

  const kwRegex =
    /(?:code|otp|pin|passcode|token|verify|verification|confirm|confirmation|one-time|mã|xác\s*thực|xác\s*nhận|đăng\s*nhập)[^\dA-Za-z]{0,35}(?:G-)?(\d{3}-\d{3}|\b\d{4,8}\b)/i;
  const kwMatch = combined.match(kwRegex);
  if (kwMatch) {
    return kwMatch[1].replace(/-/g, "");
  }

  const gMatch = combined.match(/\bG-(\d{6})\b/);
  if (gMatch) return gMatch[1];

  const sixMatch = combined.match(/\b(\d{6})\b/);
  if (sixMatch) return sixMatch[1];

  const withoutCopyrightYears = combined.replace(
    /(?:©|&copy;|copyright)\s*(?:19|20)\d{2}\b/gi,
    " "
  );
  const candidates = [...withoutCopyrightYears.matchAll(/\b(\d{4,8})\b/g)].map(
    (m) => m[1]
  );
  const nonYear = candidates.find(
    (n) => !(n.length === 4 && Number(n) >= 1990 && Number(n) <= 2035)
  );
  return nonYear || candidates[0] || null;
}

export function extractLinks(text = "", html = "") {
  const found = new Set();

  const hrefRegex = /<a\b[^>]*?\bhref\s*=\s*["']([^"']+)["']/gi;
  let match;
  while ((match = hrefRegex.exec(html)) !== null) {
    const cleanUrl = decodeHtmlEntities(match[1].trim());
    if (/^https?:\/\//i.test(cleanUrl)) {
      found.add(cleanUrl);
    }
  }

  const textUrlRegex = /https?:\/\/[^\s<>"')\]]+/gi;
  while ((match = textUrlRegex.exec(text)) !== null) {
    const cleanUrl = decodeHtmlEntities(match[0].replace(/[.,;!?]+$/, ""));
    found.add(cleanUrl);
  }

  const filtered = [...found].filter(
    (u) =>
      !/\.(?:png|jpe?g|gif|svg|webp|ico|css|js|woff2?|ttf)(?:\?|$)/i.test(u) &&
      !/unsubscribe|privacy[-_]?policy|terms[-_]?of[-_]?service/i.test(u)
  );

  const verifyLink =
    filtered.find((u) =>
      /(?:verify|confirm|activate|activation|auth|magic|token|validate|callback|accept|approve|signin|login|reset)/i.test(
        u
      )
    ) ||
    filtered[0] ||
    null;

  return {
    verifyLink,
    links: filtered.slice(0, 30),
  };
}

async function saveInboundMessage(db, { recipients, sender, senderName, subject, textBody, htmlBody }) {
  const cleanText = (textBody || stripHtml(htmlBody || "")).trim();
  const cleanHtml = htmlBody || "";
  const otp = extractOtp(subject, cleanText);
  const { verifyLink, links } = extractLinks(cleanText, cleanHtml);
  const now = Date.now();

  const validRecipients = [...new Set(recipients.map((r) => String(r || "").toLowerCase().trim()).filter((r) => r.includes("@")))];
  if (validRecipients.length === 0) return 0;

  const stmts = validRecipients.map((recipient) => {
    const domain = recipient.split("@")[1] || "";
    return db
      .prepare(
        `INSERT INTO emails (
          id, recipient, domain, sender, sender_name, subject,
          otp, verify_link, links_json, text_body, html_body, is_read, received_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12)`
      )
      .bind(
        crypto.randomUUID(),
        recipient,
        domain,
        (sender || "").toLowerCase().trim(),
        senderName || "",
        subject || "",
        otp,
        verifyLink,
        JSON.stringify(links),
        cleanText.slice(0, MAX_BODY_CHARS),
        cleanHtml.slice(0, MAX_BODY_CHARS),
        now
      );
  });

  await db.batch(stmts);
  return validRecipients.length;
}

function normalizeAddressList(input) {
  const out = [];
  if (!input) return out;
  if (typeof input === "string") {
    const parsed = parseFromHeader(input);
    if (parsed.address) out.push(parsed.address);
    return out;
  }
  if (Array.isArray(input)) {
    for (const item of input) {
      if (typeof item === "string") {
        const parsed = parseFromHeader(item);
        if (parsed.address) out.push(parsed.address);
      } else if (item && typeof item === "object" && item.address) {
        out.push(String(item.address).toLowerCase().trim());
      }
    }
    return out;
  }
  if (typeof input === "object") {
    if (Array.isArray(input.value)) return normalizeAddressList(input.value);
    if (input.address) out.push(String(input.address).toLowerCase().trim());
    else if (typeof input.text === "string") return normalizeAddressList(input.text);
  }
  return out;
}

function randomSlug(length = 10) {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatMessageRow(row, includeHtml = false) {
  if (!row) return null;
  let links = [];
  try {
    links = JSON.parse(row.links_json || "[]");
  } catch {
    links = [];
  }
  const item = {
    id: row.id,
    to: row.recipient,
    domain: row.domain,
    from: row.sender,
    from_name: row.sender_name || "",
    subject: row.subject || "",
    otp: row.otp || null,
    verify_link: row.verify_link || null,
    links,
    text: row.text_body || "",
    is_read: Boolean(row.is_read),
    received_at: row.received_at,
  };
  if (includeHtml) {
    item.html = row.html_body || "";
  }
  return item;
}

async function queryLatestForRecipient(db, { to, unreadOnly, sinceMs, senderFilter }) {
  const conditions = ["recipient = ?1", "received_at >= ?2"];
  const binds = [to, sinceMs];

  if (unreadOnly) {
    conditions.push("is_read = 0");
  }
  if (senderFilter) {
    conditions.push("LOWER(sender) LIKE ?3");
    binds.push(`%${senderFilter.toLowerCase()}%`);
  }

  const sql = `
    SELECT id, recipient, domain, sender, sender_name, subject, otp, verify_link,
           links_json, text_body, html_body, is_read, received_at
    FROM emails
    WHERE ${conditions.join(" AND ")}
    ORDER BY received_at DESC
    LIMIT 1
  `;

  return db.prepare(sql).bind(...binds).first();
}

export default {
  // 1. Nhận trực tiếp qua Cloudflare Email Routing (nếu domain trỏ NS về Cloudflare)
  async email(message, env, ctx) {
    await ensureSchema(env.DB);
    const parsed = await parseRawEmail(message.raw);
    await saveInboundMessage(env.DB, {
      recipients: [message.to || parsed.to?.address || ""],
      sender: parsed.from?.address || message.from || "",
      senderName: parsed.from?.name || "",
      subject: parsed.subject || "",
      textBody: parsed.text || "",
      htmlBody: parsed.html || "",
    });
  },

  // 2. HTTP Endpoints (POST /inbound cho ForwardEmail.net + GET /otp, /new, /mail cho Server)
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "GET" && (path === "/" || path === "/health")) {
      await ensureSchema(env.DB);
      return jsonResponse({ ok: true, service: "worker-email-multi", inbound_webhook: true, timestamp: Date.now() });
    }

    // POST /inbound (hoặc /webhook): Nhận JSON từ ForwardEmail.net hoặc raw MIME (Write-Only bằng INBOUND_KEY)
    if (request.method === "POST" && (path === "/inbound" || path === "/webhook")) {
      if (!isInboundAuthorized(request, url, env)) {
        return jsonResponse({ ok: false, error: "Unauthorized inbound webhook" }, 401);
      }
      await ensureSchema(env.DB);

      const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
      let inserted = 0;

      if (contentType.includes("application/json")) {
        const payload = await request.json();
        let recipients = [
          ...normalizeAddressList(payload.recipients),
          ...normalizeAddressList(payload.session?.envelope?.rcptTo),
          ...normalizeAddressList(payload.to),
        ];

        let sender = "";
        let senderName = "";
        if (payload.from?.value?.[0]) {
          sender = payload.from.value[0].address || "";
          senderName = payload.from.value[0].name || "";
        } else if (typeof payload.from === "string") {
          const pf = parseFromHeader(payload.from);
          sender = pf.address;
          senderName = pf.name;
        }
        if (!sender) {
          sender = payload.session?.sender || payload.session?.envelope?.mailFrom?.address || "";
        }

        let subject = typeof payload.subject === "string" ? payload.subject : "";
        let htmlBody = typeof payload.html === "string" ? payload.html : "";
        let textBody = typeof payload.text === "string" ? payload.text : "";

        if (!textBody && !htmlBody && typeof payload.raw === "string") {
          const parsedRaw = await parseRawEmail(payload.raw);
          subject = subject || parsedRaw.subject;
          textBody = parsedRaw.text;
          htmlBody = parsedRaw.html;
          sender = sender || parsedRaw.from?.address || "";
          senderName = senderName || parsedRaw.from?.name || "";
          if (recipients.length === 0 && parsedRaw.to?.address) {
            recipients.push(parsedRaw.to.address);
          }
        }

        inserted = await saveInboundMessage(env.DB, {
          recipients,
          sender,
          senderName,
          subject,
          textBody,
          htmlBody,
        });
      } else {
        // Hỗ trợ cả POST raw message/rfc822 từ Email Worker vệ tinh
        const parsed = await parseRawEmail(request.body);
        const envTo = request.headers.get("X-Envelope-To") || parsed.to?.address || "";
        const envFrom = request.headers.get("X-Envelope-From") || "";
        inserted = await saveInboundMessage(env.DB, {
          recipients: [envTo],
          sender: parsed.from?.address || envFrom,
          senderName: parsed.from?.name || "",
          subject: parsed.subject || "",
          textBody: parsed.text || "",
          htmlBody: parsed.html || "",
        });
      }

      return jsonResponse({ ok: true, inserted });
    }

    // Toàn bộ các API ĐỌC / XÓA bên dưới BẮT BUỘC phải dùng API_KEY chính (INBOUND_KEY không đọc được!)
    if (!isAuthorized(request, url, env.API_KEY)) {
      return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
    }

    await ensureSchema(env.DB);

    if (request.method === "GET" && (path === "/new" || path === "/random")) {
      const paramDomains = url.searchParams.get("domain") || url.searchParams.get("domains") || "";
      const rawPool = paramDomains || env.DOMAINS || "";
      const domains = rawPool
        .split(",")
        .map((d) => d.trim().toLowerCase())
        .filter(Boolean);

      if (domains.length === 0) {
        return jsonResponse(
          { ok: false, error: "No domains configured. Pass ?domain=... or set DOMAINS var." },
          400
        );
      }

      const chosenDomain = domains[Math.floor(Math.random() * domains.length)];
      const prefix = (url.searchParams.get("prefix") || "").replace(/[^a-zA-Z0-9._-]/g, "").toLowerCase();
      const localPart = prefix ? `${prefix}_${randomSlug(6)}` : randomSlug(10);
      const email = `${localPart}@${chosenDomain}`;

      if (url.searchParams.get("format") === "text") {
        return textResponse(email);
      }
      return jsonResponse({ ok: true, email, domain: chosenDomain });
    }

    if (request.method === "GET" && path === "/otp") {
      const to = (url.searchParams.get("to") || url.searchParams.get("email") || "")
        .toLowerCase()
        .trim();
      if (!to) {
        return jsonResponse({ ok: false, error: "Missing 'to' parameter" }, 400);
      }

      const waitSec = Math.min(Math.max(Number(url.searchParams.get("wait") || 0), 0), MAX_WAIT_SEC);
      const unreadOnly = url.searchParams.get("unread") !== "0";
      const consume = url.searchParams.get("consume") !== "0";
      const sinceMs = normalizeSince(url.searchParams.get("since"));
      const senderFilter = (url.searchParams.get("sender") || url.searchParams.get("from") || "").trim();
      const format = (url.searchParams.get("format") || "json").toLowerCase();

      const deadline = Date.now() + waitSec * 1000;
      let row = null;

      while (true) {
        row = await queryLatestForRecipient(env.DB, { to, unreadOnly, sinceMs, senderFilter });
        if (row || Date.now() >= deadline) break;
        await sleep(POLL_STEP_MS);
      }

      if (!row) {
        if (format === "text" || format === "link") {
          return textResponse("", 204);
        }
        return jsonResponse({ ok: true, found: false, to, otp: null, verify_link: null });
      }

      if (consume && !row.is_read) {
        await env.DB.prepare(`UPDATE emails SET is_read = 1 WHERE id = ?1`).bind(row.id).run();
        row.is_read = 1;
      }

      if (format === "text") {
        return textResponse(row.otp || "", row.otp ? 200 : 204);
      }
      if (format === "link") {
        return textResponse(row.verify_link || "", row.verify_link ? 200 : 204);
      }

      return jsonResponse({
        ok: true,
        found: true,
        id: row.id,
        to: row.recipient,
        from: row.sender,
        subject: row.subject || "",
        otp: row.otp || null,
        verify_link: row.verify_link || null,
        text: row.text_body || "",
        received_at: row.received_at,
      });
    }

    if (request.method === "GET" && (path === "/mail" || path === "/messages")) {
      const id = (url.searchParams.get("id") || "").trim();
      const includeHtml = url.searchParams.get("html") === "1" || Boolean(id);

      if (id) {
        const row = await env.DB.prepare(`SELECT * FROM emails WHERE id = ?1`).bind(id).first();
        return jsonResponse({
          ok: true,
          found: Boolean(row),
          message: formatMessageRow(row, true),
        });
      }

      const to = (url.searchParams.get("to") || url.searchParams.get("email") || "")
        .toLowerCase()
        .trim();
      const domain = (url.searchParams.get("domain") || "").toLowerCase().trim();

      if (!to && !domain) {
        return jsonResponse({ ok: false, error: "Provide 'to', 'domain', or 'id'" }, 400);
      }

      const waitSec = Math.min(Math.max(Number(url.searchParams.get("wait") || 0), 0), MAX_WAIT_SEC);
      const limit = Math.min(Math.max(Number(url.searchParams.get("limit") || 20), 1), 100);
      const unreadOnly = url.searchParams.get("unread") === "1";
      const sinceMs = normalizeSince(url.searchParams.get("since"));
      const deadline = Date.now() + waitSec * 1000;

      let rows = [];
      while (true) {
        const conditions = ["received_at >= ?1"];
        const binds = [sinceMs];

        if (to) {
          binds.push(to);
          conditions.push(`recipient = ?${binds.length}`);
        } else {
          binds.push(domain);
          conditions.push(`domain = ?${binds.length}`);
        }

        if (unreadOnly) {
          conditions.push("is_read = 0");
        }

        binds.push(limit);
        const sql = `
          SELECT * FROM emails
          WHERE ${conditions.join(" AND ")}
          ORDER BY received_at DESC
          LIMIT ?${binds.length}
        `;

        const res = await env.DB.prepare(sql).bind(...binds).all();
        rows = res.results || [];
        if (rows.length > 0 || Date.now() >= deadline) break;
        await sleep(POLL_STEP_MS);
      }

      return jsonResponse({
        ok: true,
        count: rows.length,
        messages: rows.map((r) => formatMessageRow(r, includeHtml)),
      });
    }

    if (request.method === "DELETE" && (path === "/mail" || path === "/messages")) {
      const id = (url.searchParams.get("id") || "").trim();
      const to = (url.searchParams.get("to") || url.searchParams.get("email") || "")
        .toLowerCase()
        .trim();
      const domain = (url.searchParams.get("domain") || "").toLowerCase().trim();

      let res;
      if (id) {
        res = await env.DB.prepare(`DELETE FROM emails WHERE id = ?1`).bind(id).run();
      } else if (to) {
        res = await env.DB.prepare(`DELETE FROM emails WHERE recipient = ?1`).bind(to).run();
      } else if (domain) {
        res = await env.DB.prepare(`DELETE FROM emails WHERE domain = ?1`).bind(domain).run();
      } else {
        return jsonResponse({ ok: false, error: "Provide 'id', 'to', or 'domain' to delete" }, 400);
      }

      return jsonResponse({ ok: true, deleted: res.meta?.changes || 0 });
    }

    return jsonResponse({ ok: false, error: "Not Found" }, 404);
  },

  async scheduled(event, env, ctx) {
    await ensureSchema(env.DB);
    const hours = Math.max(Number(env.RETENTION_HOURS || 24), 1);
    const cutoff = Date.now() - hours * 60 * 60 * 1000;
    await env.DB.prepare(`DELETE FROM emails WHERE received_at < ?1`).bind(cutoff).run();
  },
};
