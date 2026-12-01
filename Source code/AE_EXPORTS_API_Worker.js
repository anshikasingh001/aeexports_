// AE EXPORTS API Worker - Step 2 (secure sessions, real logout, login rate limiting)
// Public enquiry route (/api/enquiries) is intentionally unchanged.
const ALLOWED_ORIGINS = new Set([



  "https://aeexports.com",



  "https://www.aeexports.com",



]);







const COOKIE_NAME = "__Host-ae_admin_session"; // __Host- prefix: browser only accepts it if Secure, Path=/ and no Domain



const COOKIE_SAMESITE = "Strict"; // API now lives on your own domain (api.aeexports.com), so Strict is safe







const SESSION_SECONDS = 8 * 60 * 60; // absolute session life: 8 hours



const IDLE_SECONDS = 2 * 60 * 60; // logged out after 2 hours of no activity



const PBKDF2_ITERATIONS = 100000;







const LOGIN_WINDOW_SECONDS = 15 * 60; // look-back window for failed logins



const MAX_FAILS_PER_USER = 5;



const MAX_FAILS_PER_IP = 20;







// ---------- helpers ----------
function nowSec() {



  return Math.floor(Date.now() / 1000);



}







function corsHeaders(origin) {



  const headers = {



    "Vary": "Origin",



    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",



    "Access-Control-Allow-Headers": "Content-Type, X-CSRF-Token, X-Setup-Secret",



    "Access-Control-Allow-Credentials": "true",



    "Access-Control-Max-Age": "86400",



  };



  if (ALLOWED_ORIGINS.has(origin)) {



    headers["Access-Control-Allow-Origin"] = origin;



  }



  return headers;



}







function json(data, status = 200, origin = "", extraHeaders = {}) {



  return new Response(JSON.stringify(data), {



    status,



    headers: {



      ...corsHeaders(origin),



      "Content-Type": "application/json; charset=utf-8",



      "Cache-Control": "no-store",



      "X-Content-Type-Options": "nosniff",



      ...extraHeaders,



    },



  });



}







function cookieResponse(data, status, origin, cookie) {



  const response = json(data, status, origin);



  const headers = new Headers(response.headers);



  headers.append("Set-Cookie", cookie);



  return new Response(response.body, { status: response.status, headers });



}







function b64url(bytes) {



  let binary = "";



  for (const byte of bytes) binary += String.fromCharCode(byte);



  return btoa(binary).replace(/\\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");



}







function fromB64url(value) {



  const padded = value.replace(/-/g, "+").replace(/_/g, "/")



    + "=".repeat((4 - value.length % 4) % 4);



  const binary = atob(padded);



  return Uint8Array.from(binary, c => c.charCodeAt(0));



}







function randomBytes(length) {



  const bytes = new Uint8Array(length);



  crypto.getRandomValues(bytes);



  return bytes;



}







async function sha256Hex(text) {



  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));



  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");



}







// Constant-time string comparison (does not leak where strings differ)
function safeEqual(a, b) {



  const x = new TextEncoder().encode(String(a));



  const y = new TextEncoder().encode(String(b));



  let diff = x.length ^ y.length;



  const len = Math.max(x.length, y.length);



  for (let i = 0; i < len; i++) diff |= (x[i] || 0) ^ (y[i] || 0);



  return diff === 0;



}







async function hashPassword(password) {



  const salt = randomBytes(16);



  const key = await crypto.subtle.importKey(



    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]



  );



  const bits = await crypto.subtle.deriveBits(



    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },



    key, 256



  );



  return `pbkdf2$${PBKDF2_ITERATIONS}$${b64url(salt)}$${b64url(new Uint8Array(bits))}`;



}







async function verifyPassword(password, stored) {



  try {



    const [scheme, iterationsText, saltText, hashText] = String(stored).split("$");



    const iterations = Number(iterationsText);



    if (scheme !== "pbkdf2" || !Number.isInteger(iterations)



        || iterations < 100000 || iterations > 1000000) return false;



    const key = await crypto.subtle.importKey(



      "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]



    );



    const bits = await crypto.subtle.deriveBits(



      { name: "PBKDF2", salt: fromB64url(saltText), iterations, hash: "SHA-256" },



      key, 256



    );



    const actual = new Uint8Array(bits);



    const expected = fromB64url(hashText);



    if (actual.length !== expected.length) return false;



    let diff = 0;



    for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];



    return diff === 0;



  } catch {



    return false;



  }



}







// Used so a wrong username takes the same time as a wrong password
let dummyHashPromise = null;



function getDummyHash() {



  if (!dummyHashPromise) dummyHashPromise = hashPassword("dummy-password-for-timing");



  return dummyHashPromise;



}







function getCookie(request, name) {



  const cookie = request.headers.get("Cookie") || "";



  for (const item of cookie.split(";")) {



    const [key, ...rest] = item.trim().split("=");



    if (key === name) return rest.join("=");



  }



  return "";



}







function sessionCookie(value, maxAge = SESSION_SECONDS) {



  return `${COOKIE_NAME}=${value}; Path=/; HttpOnly; Secure; SameSite=${COOKIE_SAMESITE}; Max-Age=${maxAge}`;



}







function clearSessionCookie() {



  return `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=${COOKIE_SAMESITE}; Max-Age=0`;



}







async function readJson(request) {



  try {



    return await request.json();



  } catch {



    return null;



  }



}







function validText(value, max) {



  return typeof value === "string" && value.trim().length > 0



    && value.trim().length <= max;



}








function cleanString(value, max = 5000) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function cleanStringArray(value, maxItems = 30, maxLength = 300) {
  if (!Array.isArray(value)) return [];
  return value.slice(0, maxItems).map(item => cleanString(item, maxLength)).filter(Boolean);
}

function cleanProductImages(value) {
  if (!Array.isArray(value)) return [];
  return value.slice(0, 12).map(item => cleanString(item, 300000))
    .filter(item => /^(https?:\/\/|data:image\/(jpeg|png|webp);base64,)/i.test(item));
}

function buildProductDetails(data) {
  const specifications = data?.specifications && typeof data.specifications === "object"
    && !Array.isArray(data.specifications) ? data.specifications : {};
  const safeSpecifications = {};
  for (const [key, value] of Object.entries(specifications).slice(0, 40)) {
    const cleanKey = cleanString(key, 80);
    const cleanValue = cleanString(String(value ?? ""), 300);
    if (cleanKey && cleanValue) safeSpecifications[cleanKey] = cleanValue;
  }
  return {
    short_description: cleanString(data?.short_description, 500),
    features: cleanStringArray(data?.features),
    specifications: safeSpecifications,
    material: cleanString(data?.material, 120),
    color: cleanString(data?.color, 120),
    size: cleanString(data?.size, 120),
    weight: cleanString(data?.weight, 80),
    dimensions: cleanString(data?.dimensions, 120),
    variants: cleanStringArray(data?.variants, 30, 120),
    packaging: cleanString(data?.packaging, 500),
    origin: cleanString(data?.origin, 100) || "India",
    applications: cleanStringArray(data?.applications, 30, 300),
    images: cleanProductImages(data?.images)
  };
}

async function saveProductDetails(env, productId, details) {
  await env.DB.prepare(`
    INSERT INTO product_catalog_details (product_id, details_json, updated_at)
    VALUES (?, ?, ?)
    ON CONFLICT(product_id) DO UPDATE SET
      details_json = excluded.details_json,
      updated_at = excluded.updated_at
  `).bind(productId, JSON.stringify(details), nowSec()).run();
}

function attachProductDetails(row) {
  let details = {};
  try { details = JSON.parse(row.details_json || "{}"); } catch {}
  const { details_json, ...product } = row;
  return { ...product, ...details, images: Array.isArray(details.images) ? details.images : [] };
}

// JSON-backed settings helpers: the confirmed D1 schema has site_settings, but
// does not have product_inventory, product_metadata, or categories tables.
async function readSettingJson(env, key, fallback) {
  const row = await env.DB.prepare("SELECT setting_value FROM site_settings WHERE setting_key = ? LIMIT 1").bind(key).first();
  try { return JSON.parse(row?.setting_value || ""); } catch { return fallback; }
}
async function writeSettingJson(env, key, value) {
  await env.DB.prepare(`INSERT INTO site_settings (setting_key, setting_value, updated_at)
    VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET
    setting_value = excluded.setting_value, updated_at = excluded.updated_at`
  ).bind(key, JSON.stringify(value), nowSec()).run();
}
async function readProductInventory(env) {
  const value = await readSettingJson(env, "product_inventory", {});
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}
async function readProductCategories(env) {
  const value = await readSettingJson(env, "product_categories", []);
  return Array.isArray(value) ? value : [];
}

function clientIp(request) {



  return request.headers.get("CF-Connecting-IP") || "unknown";



}







// ---------- sessions (stored in D1, so logout really invalidates them) ----------
async function createSession(env, request, adminId) {



  const now = nowSec();



  const token = b64url(randomBytes(32));



  const csrf = b64url(randomBytes(24));



  await env.DB.prepare(`



    INSERT INTO admin_sessions



      (admin_id, token_hash, csrf_token, ip, user_agent, created_at, last_seen_at, expires_at)



    VALUES (?, ?, ?, ?, ?, ?, ?, ?)



  `).bind(



    adminId,



    await sha256Hex(token),



    csrf,



    clientIp(request),



    (request.headers.get("User-Agent") || "").slice(0, 200),



    now, now, now + SESSION_SECONDS



  ).run();



  return { token, csrf };



}







async function requireAdmin(request, env) {



  const token = getCookie(request, COOKIE_NAME);



  if (!token || token.length > 200) return { error: "Unauthorized", status: 401 };







  const now = nowSec();



  const row = await env.DB.prepare(`



    SELECT s.id, s.admin_id, s.csrf_token, s.last_seen_at, s.expires_at, a.username



    FROM admin_sessions s



    JOIN admin_users a ON a.id = s.admin_id



    WHERE s.token_hash = ? LIMIT 1



  `).bind(await sha256Hex(token)).first();







  if (!row || row.expires_at <= now || row.last_seen_at + IDLE_SECONDS <= now) {



    if (row) await env.DB.prepare("DELETE FROM admin_sessions WHERE id = ?").bind(row.id).run();



    return { error: "Unauthorized", status: 401 };



  }







  if (now - row.last_seen_at > 60) {



    await env.DB.prepare("UPDATE admin_sessions SET last_seen_at = ? WHERE id = ?")



      .bind(now, row.id).run();



  }







  return {



    session: {



      id: row.id,



      adminId: Number(row.admin_id),



      username: row.username,



      csrf: row.csrf_token,



    },



    csrf: request.headers.get("X-CSRF-Token") || "",



  };



}







function requireCsrf(auth) {



  return Boolean(auth.session && auth.csrf && safeEqual(auth.csrf, auth.session.csrf));



}









const ADMIN_EMAIL = "arun71mehta@gmail.com";

const OTP_TTL_SECONDS = 5 * 60;



async function sendAdminOtp(env, code, purpose) {

  if (!env.RESEND_API_KEY || !env.EMAIL_FROM) {

    throw new Error("Email service is not configured. Set RESEND_API_KEY and EMAIL_FROM Worker secrets.");

  }

  const subject = purpose === "login" ? "AE EXPORTS admin login verification" : "AE EXPORTS password reset verification";

  const html = `\<div style="font-family:Arial,sans-serif">\<h2>AE EXPORTS\</h2>\<p>Your verification code is:\</p>\<p style="font-size:30px;font-weight:bold;letter-spacing:8px">${code}\</p>\<p>This code expires in 5 minutes. Do not share it with anyone.\</p>\</div>`;

  const resp = await fetch("https://api.resend.com/emails", {

    method: "POST", headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },

    body: JSON.stringify({ from: env.EMAIL_FROM, to: [ADMIN_EMAIL], subject, html })

  });

  if (!resp.ok) { const detail = await resp.text(); console.error("OTP email provider error", resp.status, detail.slice(0,300)); throw new Error("Could not send verification email. Check sender verification and email service settings."); }

}



async function issueOtp(env, purpose, username) {

  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6,"0");

  const salt = b64url(randomBytes(16));

  const hash = await sha256Hex(`${salt}:${code}`);

  const now = nowSec();

  await env.DB.prepare("DELETE FROM admin_otps WHERE expires_at < ? OR consumed_at IS NOT NULL").bind(now).run();

  await env.DB.prepare("INSERT INTO admin_otps (username,purpose,salt,code_hash,attempts,created_at,expires_at) VALUES (?,?,?,?,0,?,?)")

    .bind(username,purpose,salt,hash,now,now+OTP_TTL_SECONDS).run();

  await sendAdminOtp(env,code,purpose);

}



async function consumeOtp(env, username, purpose, code) {

  const row = await env.DB.prepare("SELECT id,salt,code_hash,attempts,expires_at FROM admin_otps WHERE username=? AND purpose=? AND consumed_at IS NULL ORDER BY id DESC LIMIT 1").bind(username,purpose).first();

  if (!row || Number(row.expires_at) < nowSec() || Number(row.attempts) >= 5) return false;

  const valid = safeEqual(await sha256Hex(`${row.salt}:${String(code||"")}`), row.code_hash);

  if (!valid) { await env.DB.prepare("UPDATE admin_otps SET attempts=attempts+1 WHERE id=?").bind(row.id).run(); return false; }

  await env.DB.prepare("UPDATE admin_otps SET consumed_at=? WHERE id=?").bind(nowSec(),row.id).run();

  return true;

}



// ---------- main handler ----------
async function handle(request, env, origin) {



  const url = new URL(request.url);



  const cors = corsHeaders(origin);







  if (origin && !ALLOWED_ORIGINS.has(origin)) {



    return new Response("Origin not allowed", { status: 403 });



  }







  if (request.method === "OPTIONS") {



    return new Response(null, { status: 204, headers: cors });



  }







  if (!env.DB) return json({ success: false, message: "D1 binding DB missing" }, 500, origin);







  // Health check
  if (url.pathname === "/api/health" && request.method === "GET") {



    return json({ success: true, message: "AE EXPORTS API is running" }, 200, origin);



  }


  // Public social links used by every page of the AE EXPORTS website.
  if (url.pathname === "/api/social-links" && request.method === "GET") {
    const row = await env.DB.prepare(
      "SELECT setting_value FROM site_settings WHERE setting_key = ? LIMIT 1"
    ).bind("social_links").first();
    let links = {};
    try { links = JSON.parse(row?.setting_value || "{}"); } catch {}
    return json({ success: true, links }, 200, origin);
  }








  // Public editable website content and store profile.
  if (url.pathname === "/api/site-settings" && request.method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT setting_key, setting_value FROM site_settings WHERE setting_key IN (?, ?)"
    ).bind("website_content", "store_settings").all();
    const values = {};
    for (const row of (rows.results || [])) {
      try { values[row.setting_key] = JSON.parse(row.setting_value || "{}"); } catch { values[row.setting_key] = {}; }
    }
    return json({ success: true, content: values.website_content || {}, settings: values.store_settings || {} }, 200, origin);
  }


  // Public product-page photo gallery. Images are managed from the admin panel.
  if (url.pathname === "/api/gallery" && request.method === "GET") {
    const row = await env.DB.prepare("SELECT setting_value FROM site_settings WHERE setting_key = ? LIMIT 1").bind("product_gallery").first();
    let gallery = []; try { gallery = JSON.parse(row?.setting_value || "[]"); } catch {}
    return json({ success: true, gallery: Array.isArray(gallery) ? gallery : [] }, 200, origin);
  }

  // Public product catalogue: published products only. Never expose price/currency.
  if (url.pathname === "/api/products" && request.method === "GET") {
    const result = await env.DB.prepare(`
      SELECT p.id, p.name, p.sku, p.category, p.description, p.image_url, p.created_at,
             d.details_json
      FROM products p LEFT JOIN product_catalog_details d ON d.product_id = p.id
      WHERE p.is_active = 1 ORDER BY p.id DESC
    `).all();
    return json({ success: true, products: (result.results || []).map(attachProductDetails) }, 200, origin);
  }

  const publicProductMatch = url.pathname.match(/^\/api\/products\/(\d+)$/);
  if (publicProductMatch && request.method === "GET") {
    const id = Number(publicProductMatch[1]);
    const row = await env.DB.prepare(`
      SELECT p.id, p.name, p.sku, p.category, p.description, p.image_url, p.created_at,
             d.details_json
      FROM products p LEFT JOIN product_catalog_details d ON d.product_id = p.id
      WHERE p.id = ? AND p.is_active = 1 LIMIT 1
    `).bind(id).first();
    if (!row) return json({ success: false, message: "Product not found" }, 404, origin);
    return json({ success: true, product: attachProductDetails(row) }, 200, origin);
  }

  // Public enquiry submission (existing website form) - unchanged behaviour
  if (url.pathname === "/api/enquiries" && request.method === "POST") {



    const data = await readJson(request);



    if (!data) return json({ success: false, message: "Invalid JSON" }, 400, origin);







    const name = String(data.name || "").trim();



    const email = String(data.email || "").trim();



    const phone = String(data.phone || "").trim();



    const country = String(data.country || "").trim();



    const product = String(data.product || "").trim();



    const message = String(data.message || "").trim();







    if (!name || (!email && !phone)) {



      return json({ success: false, message: "Name and email or phone are required" }, 400, origin);



    }



    if (name.length > 120 || email.length > 254 || phone.length > 30



        || country.length > 100 || product.length > 200 || message.length > 5000) {



      return json({ success: false, message: "One or more fields are too long" }, 400, origin);



    }







    try {



      const result = await env.DB.prepare(`



        INSERT INTO enquiries (name, email, phone, country, product, message)



        VALUES (?, ?, ?, ?, ?, ?)



      `).bind(name, email, phone, country, product, message).run();







      return json({



        success: true,



        message: "Enquiry submitted successfully",



        enquiryId: result.meta.last_row_id,



      }, 201, origin);



    } catch (error) {



      console.error("Enquiry insert failed", error);



      return json({ success: false, message: "Unable to submit enquiry" }, 500, origin);



    }



  }







  // One-time first-admin setup (closed once an admin exists)
  if (url.pathname === "/api/admin/setup" && request.method === "POST") {



    if (!env.ADMIN_SETUP_SECRET || env.ADMIN_SETUP_SECRET.length < 32) {



      return json({ success: false, message: "Setup is not available" }, 404, origin);



    }



    if (!safeEqual(request.headers.get("X-Setup-Secret") || "", env.ADMIN_SETUP_SECRET)) {



      return json({ success: false, message: "Forbidden" }, 403, origin);



    }



    const data = await readJson(request);



    const username = String(data?.username || "").trim();



    const password = String(data?.password || "");



    if (!/^[A-Za-z0-9_.-]{4,40}$/.test(username)) {



      return json({ success: false, message: "Username must be 4-40 characters (letters, numbers, ., _, -)" }, 400, origin);



    }



    if (password.length < 14 || password.length > 128) {



      return json({ success: false, message: "Password must be 14-128 characters" }, 400, origin);



    }



    try {



      const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM admin_users").first();



      if (Number(count?.total || 0) > 0) {



        return json({ success: false, message: "Admin already exists. Setup is closed." }, 409, origin);



      }



      const passwordHash = await hashPassword(password);



      await env.DB.prepare(



        "INSERT INTO admin_users (username, password_hash) VALUES (?, ?)"



      ).bind(username, passwordHash).run();



      return json({ success: true, message: "First admin created. Delete ADMIN_SETUP_SECRET now." }, 201, origin);



    } catch (error) {



      console.error("Admin setup failed", error);



      return json({ success: false, message: "Unable to create admin" }, 500, origin);



    }



  }







  // Login (with rate limiting)
  if (url.pathname === "/api/admin/login" && request.method === "POST") {



    const data = await readJson(request);



    const username = String(data?.username || "").trim();



    const password = String(data?.password || "");



    if (!username || !password || username.length > 40 || password.length > 128) {



      return json({ success: false, message: "Invalid username or password" }, 400, origin);



    }







    const ip = clientIp(request);



    const userKey = "user:" + username.toLowerCase();



    const ipKey = "ip:" + ip;



    const now = nowSec();



    const since = now - LOGIN_WINDOW_SECONDS;







    try {



      // Are we over the failed-attempt limit?
      const counts = await env.DB.prepare(`



        SELECT key, COUNT(*) AS n, MIN(created_at) AS oldest



        FROM login_attempts



        WHERE key IN (?, ?) AND created_at > ?



        GROUP BY key



      `).bind(userKey, ipKey, since).all();







      let retryAfter = 0;



      for (const row of counts.results || []) {



        const limit = row.key === userKey ? MAX_FAILS_PER_USER : MAX_FAILS_PER_IP;



        if (Number(row.n) >= limit) {



          retryAfter = Math.max(retryAfter, Number(row.oldest) + LOGIN_WINDOW_SECONDS - now);



        }



      }



      if (retryAfter > 0) {



        const minutes = Math.max(1, Math.ceil(retryAfter / 60));



        return json(



          { success: false, message: `Too many failed attempts. Try again in ${minutes} minute(s).` },



          429, origin, { "Retry-After": String(retryAfter) }



        );



      }







      const admin = await env.DB.prepare(



        "SELECT id, username, password_hash FROM admin_users WHERE username = ? LIMIT 1"



      ).bind(username).first();







      // Always do a hash comparison so timing doesn't reveal valid usernames
      const valid = admin



        ? await verifyPassword(password, admin.password_hash)



        : (await verifyPassword(password, await getDummyHash()), false);







      if (!valid) {



        await env.DB.batch([



          env.DB.prepare("INSERT INTO login_attempts (key, created_at) VALUES (?, ?)").bind(userKey, now),



          env.DB.prepare("INSERT INTO login_attempts (key, created_at) VALUES (?, ?)").bind(ipKey, now),



        ]);



        return json({ success: false, message: "Invalid username or password" }, 401, origin);



      }







      // Password is correct; require a one-time email code before creating a session.
      await env.DB.batch([

        env.DB.prepare("DELETE FROM login_attempts WHERE key = ?").bind(userKey),

        env.DB.prepare("DELETE FROM login_attempts WHERE created_at < ?").bind(now - 24 * 60 * 60),

        env.DB.prepare("DELETE FROM admin_sessions WHERE expires_at < ?").bind(now),

      ]);

      try { await issueOtp(env, "login", admin.username); }

      catch (mailError) { console.error("Login OTP delivery failed", mailError.message); return json({success:false,message:mailError.message},503,origin); }

      return json({success:true,otpRequired:true,message:"Verification code sent to the registered admin email."},200,origin);



    } catch (error) {



      console.error("Admin login failed", error?.message || "unknown error");



      return json({ success: false, message: "Login failed" }, 500, origin);



    }



  }







  // Verify email OTP for admin login; session is created only after successful OTP.
  if (url.pathname === "/api/admin/verify-otp" && request.method === "POST") {

    const data = await readJson(request); const username = String(data?.username||"").trim();

    if (!username || !/^\d{6}$/.test(String(data?.otp||""))) return json({success:false,message:"Enter the six-digit code."},400,origin);

    const admin = await env.DB.prepare("SELECT id,username FROM admin_users WHERE username=? LIMIT 1").bind(username).first();

    if (!admin || !(await consumeOtp(env,username,"login",data.otp))) return json({success:false,message:"Invalid or expired verification code."},401,origin);

    const {token,csrf}=await createSession(env,request,Number(admin.id));

    return cookieResponse({success:true,message:"Login verified",user:{id:Number(admin.id),username:admin.username},csrfToken:csrf,expiresIn:SESSION_SECONDS},200,origin,sessionCookie(token));

  }



  // Forgot password: always return a generic response to avoid account enumeration.
  if (url.pathname === "/api/admin/forgot-password" && request.method === "POST") {

    const data=await readJson(request); const username=String(data?.username||"").trim();

    if (!username || username.length>40) return json({success:false,message:"Enter your admin username."},400,origin);

    const admin=await env.DB.prepare("SELECT username FROM admin_users WHERE username=? LIMIT 1").bind(username).first();

    if (admin) { try { await issueOtp(env,"reset",admin.username); } catch(e) { console.error("Reset OTP failed",e.message); return json({success:false,message:e.message},503,origin); } }

    return json({success:true,message:"If the admin account exists, a reset code has been sent to the registered email."},200,origin);

  }



  if (url.pathname === "/api/admin/reset-password" && request.method === "POST") {

    const data=await readJson(request); const username=String(data?.username||"").trim(); const password=String(data?.password||"");

    if (!username || !/^\d{6}$/.test(String(data?.otp||"")) || password.length<14 || password.length>128) return json({success:false,message:"Enter valid OTP and a password of at least 14 characters."},400,origin);

    const admin=await env.DB.prepare("SELECT id FROM admin_users WHERE username=? LIMIT 1").bind(username).first();

    if (!admin || !(await consumeOtp(env,username,"reset",data.otp))) return json({success:false,message:"Invalid or expired reset code."},401,origin);

    const hash=await hashPassword(password);

    await env.DB.batch([env.DB.prepare("UPDATE admin_users SET password_hash=? WHERE id=?").bind(hash,admin.id),env.DB.prepare("DELETE FROM admin_sessions WHERE admin_id=?").bind(admin.id)]);

    return json({success:true,message:"Password reset. Please log in again."},200,origin);

  }



  // Logout (really deletes the session in D1)
  if (url.pathname === "/api/admin/logout" && request.method === "POST") {



    const auth = await requireAdmin(request, env);



    if (auth.error) {



      // Already logged out / expired: just clear the cookie
      return cookieResponse({ success: true, message: "Logged out" }, 200, origin, clearSessionCookie());



    }



    if (!requireCsrf(auth)) return json({ success: false, message: "CSRF validation failed" }, 403, origin);



    await env.DB.prepare("DELETE FROM admin_sessions WHERE id = ?").bind(auth.session.id).run();



    return cookieResponse({ success: true, message: "Logged out" }, 200, origin, clearSessionCookie());



  }







  // Current session
  if (url.pathname === "/api/admin/me" && request.method === "GET") {



    const auth = await requireAdmin(request, env);



    if (auth.error) return json({ success: false, message: auth.error }, auth.status, origin);



    return json({



      success: true,



      user: { id: auth.session.adminId, username: auth.session.username },



      csrfToken: auth.session.csrf,



    }, 200, origin);



  }







  // All remaining admin routes require a valid session.
  if (url.pathname.startsWith("/api/admin/")) {



    const auth = await requireAdmin(request, env);



    if (auth.error) return json({ success: false, message: auth.error }, auth.status, origin);







    if (request.method !== "GET" && !requireCsrf(auth)) {



      return json({ success: false, message: "CSRF validation failed" }, 403, origin);



    }



    // Admin gallery image upload to the bound R2 bucket.
    if (url.pathname === "/api/admin/gallery/upload" && request.method === "POST") {
      if (!env.GALLERY_BUCKET) return json({ success:false, message:"R2 binding GALLERY_BUCKET is missing" }, 500, origin);
      let form;
      try { form = await request.formData(); } catch { return json({ success:false, message:"Invalid multipart upload" }, 400, origin); }
      const file = form.get("file");
      if (!file || typeof file.arrayBuffer !== "function") return json({ success:false, message:"Choose an image file to upload" }, 400, origin);
      const allowedTypes = new Set(["image/jpeg", "image/png", "image/webp"]);
      if (!allowedTypes.has(file.type)) return json({ success:false, message:"Only JPG, PNG and WebP images are allowed" }, 415, origin);
      if (file.size <= 0 || file.size > 8 * 1024 * 1024) return json({ success:false, message:"Image must be smaller than 8 MB" }, 413, origin);
      const extension = file.type === "image/jpeg" ? "jpg" : file.type === "image/png" ? "png" : "webp";
      const key = `gallery/${crypto.randomUUID()}.${extension}`;
      try {
        await env.GALLERY_BUCKET.put(key, file.stream(), { httpMetadata:{ contentType:file.type, cacheControl:"public, max-age=31536000, immutable" } });
      } catch (error) {
        console.error("Gallery R2 upload failed", error);
        return json({ success:false, message:"Could not store image in R2" }, 500, origin);
      }
      const publicBase = (env.GALLERY_PUBLIC_BASE_URL || "https://pub-d5fa27a9fe074d3282acb600ff2be463.r2.dev").replace(/\/$/, "");
      return json({ success:true, id:crypto.randomUUID(), key, url:`${publicBase}/${key}`, message:"Image uploaded" }, 201, origin);
    }

    // Delete only gallery-prefixed objects; admin session and CSRF are checked above.
    if (url.pathname === "/api/admin/gallery/image" && request.method === "DELETE") {
      if (!env.GALLERY_BUCKET) return json({ success:false, message:"R2 binding GALLERY_BUCKET is missing" }, 500, origin);
      const data = await readJson(request);
      const key = cleanString(data?.key, 300);
      if (!key.startsWith("gallery/") || key.includes("..") || key.includes("\\")) return json({ success:false, message:"Invalid gallery image key" }, 400, origin);
      try { await env.GALLERY_BUCKET.delete(key); return json({ success:true, message:"Gallery image deleted" }, 200, origin); }
      catch (error) { console.error("Gallery R2 delete failed", error); return json({ success:false, message:"Could not delete image from R2" }, 500, origin); }
    }

    // Admin CRUD for the standalone product-page gallery, stored in D1 settings.
    if (url.pathname === "/api/admin/gallery" && request.method === "GET") {
      const row = await env.DB.prepare("SELECT setting_value FROM site_settings WHERE setting_key = ? LIMIT 1").bind("product_gallery").first();
      let gallery = []; try { gallery = JSON.parse(row?.setting_value || "[]"); } catch {}
      return json({ success: true, gallery: Array.isArray(gallery) ? gallery : [] }, 200, origin);
    }
    if (url.pathname === "/api/admin/gallery" && request.method === "PUT") {
      const data = await readJson(request);
      if (!Array.isArray(data?.gallery) || data.gallery.length > 40) return json({ success:false, message:"Gallery must be an array of up to 40 images" }, 400, origin);
      const gallery = [];
      for (const item of data.gallery) {
        const urlValue = cleanString(item?.url, 2000); const caption = cleanString(item?.caption, 250);
        let parsed; try { parsed = new URL(urlValue); } catch {}
        if (!parsed || !["https:","http:"].includes(parsed.protocol) || !parsed.hostname) return json({success:false,message:"Gallery images must use valid HTTP(S) URLs"},400,origin);
        const key = cleanString(item?.key, 300);
        if (key && (!key.startsWith("gallery/") || key.includes("..") || key.includes("\\"))) return json({success:false,message:"Invalid gallery image key"},400,origin);
        gallery.push({ id: cleanString(item?.id,80) || crypto.randomUUID(), url: parsed.href, caption, ...(key ? { key } : {}) });
      }
      await env.DB.prepare(`INSERT INTO site_settings (setting_key, setting_value, updated_at) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value, updated_at=excluded.updated_at`).bind("product_gallery", JSON.stringify(gallery), nowSec()).run();
      return json({success:true,gallery,message:"Gallery saved"},200,origin);
    }

    // Admin social links: saved in D1 and published to all public pages.
    if (url.pathname === "/api/admin/social-links" && request.method === "GET") {
      const row = await env.DB.prepare(
        "SELECT setting_value FROM site_settings WHERE setting_key = ? LIMIT 1"
      ).bind("social_links").first();
      let links = {};
      try { links = JSON.parse(row?.setting_value || "{}"); } catch {}
      return json({ success: true, links }, 200, origin);
    }

    if (url.pathname === "/api/admin/social-links" && request.method === "PUT") {
      const data = await readJson(request);
      if (!data || !data.links || typeof data.links !== "object" || Array.isArray(data.links)) {
        return json({ success: false, message: "Invalid social links payload" }, 400, origin);
      }
      const allowed = ["facebook", "instagram", "linkedin", "youtube", "x", "pinterest"];
      const links = {};
      for (const key of allowed) {
        const value = cleanString(data.links[key], 500);
        if (value) {
          let parsed;
          try { parsed = new URL(value); } catch {}
          if (!parsed || parsed.protocol !== "https:" || !parsed.hostname) {
            return json({ success: false, message: "Enter a valid HTTPS URL for " + key }, 400, origin);
          }
          links[key] = parsed.href;
        } else {
          links[key] = "";
        }
      }
      await env.DB.prepare(`
        INSERT INTO site_settings (setting_key, setting_value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(setting_key) DO UPDATE SET
          setting_value = excluded.setting_value,
          updated_at = excluded.updated_at
      `).bind("social_links", JSON.stringify(links), nowSec()).run();
      return json({ success: true, links, message: "Social links saved" }, 200, origin);
    }








    // Admin editable website content and store profile (D1-backed).
    if (url.pathname === "/api/admin/site-settings" && request.method === "GET") {
      const rows = await env.DB.prepare(
        "SELECT setting_key, setting_value FROM site_settings WHERE setting_key IN (?, ?)"
      ).bind("website_content", "store_settings").all();
      const values = {};
      for (const row of (rows.results || [])) {
        try { values[row.setting_key] = JSON.parse(row.setting_value || "{}"); } catch { values[row.setting_key] = {}; }
      }
      return json({ success: true, content: values.website_content || {}, settings: values.store_settings || {} }, 200, origin);
    }

    if (url.pathname === "/api/admin/site-settings" && request.method === "PUT") {
      const data = await readJson(request);
      if (!data || (!data.content && !data.settings)) {
        return json({ success: false, message: "Provide content or settings to save" }, 400, origin);
      }
      const allowed = {
        content: ["heroHeading", "heroDescription", "primaryLabel", "primaryLink", "contactEmail", "contactPhone"],
        settings: ["businessName", "websiteUrl", "businessEmail", "phone", "address"]
      };
      for (const kind of ["content", "settings"]) {
        if (!data[kind]) continue;
        if (typeof data[kind] !== "object" || Array.isArray(data[kind])) {
          return json({ success: false, message: "Invalid " + kind + " payload" }, 400, origin);
        }
        const clean = {};
        for (const key of allowed[kind]) clean[key] = cleanString(data[kind][key], key.toLowerCase().includes("description") || key === "address" ? 3000 : 500);
        for (const key of ["contactEmail", "businessEmail"]) {
          if (clean[key] && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean[key])) {
            return json({ success: false, message: "Invalid email address" }, 400, origin);
          }
        }
        if (kind === "settings" && clean.websiteUrl) {
          let parsed; try { parsed = new URL(clean.websiteUrl); } catch {}
          if (!parsed || !["https:", "http:"].includes(parsed.protocol)) return json({ success: false, message: "Invalid website URL" }, 400, origin);
        }
        await env.DB.prepare(`
          INSERT INTO site_settings (setting_key, setting_value, updated_at)
          VALUES (?, ?, ?)
          ON CONFLICT(setting_key) DO UPDATE SET
            setting_value = excluded.setting_value,
            updated_at = excluded.updated_at
        `).bind(kind === "content" ? "website_content" : "store_settings", JSON.stringify(clean), nowSec()).run();
      }
      return json({ success: true, message: "Website settings saved" }, 200, origin);
    }

    if (url.pathname === "/api/admin/change-password" && request.method === "POST") {

      const data=await readJson(request); const current=String(data?.currentPassword||""); const next=String(data?.newPassword||"");

      if(next.length<14||next.length>128) return json({success:false,message:"New password must be 14-128 characters."},400,origin);

      const admin=await env.DB.prepare("SELECT password_hash FROM admin_users WHERE id=?").bind(auth.session.adminId).first();

      if(!admin||!(await verifyPassword(current,admin.password_hash))) return json({success:false,message:"Current password is incorrect."},401,origin);

      const hash=await hashPassword(next);

      await env.DB.batch([env.DB.prepare("UPDATE admin_users SET password_hash=? WHERE id=?").bind(hash,auth.session.adminId),env.DB.prepare("DELETE FROM admin_sessions WHERE admin_id=? AND id<>?").bind(auth.session.adminId,auth.session.id)]);

      return json({success:true,message:"Password changed. Other sessions were signed out."},200,origin);

    }



    if (url.pathname === "/api/admin/dashboard" && request.method === "GET") {



      const [enquiries, newEnquiries, products, customers, orders] = await Promise.all([



        env.DB.prepare("SELECT COUNT(*) AS total FROM enquiries").first(),



        env.DB.prepare("SELECT COUNT(*) AS total FROM enquiries WHERE status = 'New'").first(),



        env.DB.prepare("SELECT COUNT(*) AS total FROM products WHERE is_active = 1").first(),



        env.DB.prepare("SELECT COUNT(*) AS total FROM customers").first(),



        env.DB.prepare("SELECT COUNT(*) AS total FROM orders").first(),



      ]);



      return json({



        success: true,



        stats: {



          enquiries: Number(enquiries?.total || 0),



          newEnquiries: Number(newEnquiries?.total || 0),



          products: Number(products?.total || 0),



          customers: Number(customers?.total || 0),



          orders: Number(orders?.total || 0),



        },



      }, 200, origin);



    }







    if (url.pathname === "/api/admin/enquiries" && request.method === "GET") {



      const limit = Math.min(Math.max(Number(url.searchParams.get("limit") || 50), 1), 100);



      const offset = Math.max(Number(url.searchParams.get("offset") || 0), 0);



      const result = await env.DB.prepare(`



        SELECT id, name, email, phone, country, product, message, status, created_at



        FROM enquiries ORDER BY id DESC LIMIT ? OFFSET ?



      `).bind(limit, offset).all();



      return json({ success: true, enquiries: result.results || [] }, 200, origin);



    }







    const enquiryMatch = url.pathname.match(/^\/api\/admin\/enquiries\/(\d+)$/);



    if (enquiryMatch && request.method === "PATCH") {



      const id = Number(enquiryMatch[1]);



      const data = await readJson(request);



      const status = String(data?.status || "");



      if (!["New", "Contacted", "Qualified", "Closed"].includes(status)) {



        return json({ success: false, message: "Invalid enquiry status" }, 400, origin);



      }



      const result = await env.DB.prepare(



        "UPDATE enquiries SET status = ? WHERE id = ?"



      ).bind(status, id).run();



      if (!result.meta.changes) return json({ success: false, message: "Enquiry not found" }, 404, origin);



      return json({ success: true, message: "Enquiry status updated" }, 200, origin);



    }







    // Admin product catalogue: uses only tables available in the confirmed D1 schema.
    if (url.pathname === "/api/admin/products" && request.method === "GET") {
      const result = await env.DB.prepare(`
        SELECT p.id, p.name, p.sku, p.category, p.description, p.image_url,
               p.is_active, p.created_at, d.details_json
        FROM products p
        LEFT JOIN product_catalog_details d ON d.product_id = p.id
        ORDER BY p.id DESC LIMIT 100
      `).all();
      const inventory = await readProductInventory(env);
      const products = (result.results || []).map(row => {
        const product = attachProductDetails(row);
        const stock = inventory[String(product.id)] || {};
        return { ...product,
          stock_quantity: Number(stock.quantity || 0),
          stock_unit: cleanString(stock.unit || "Pieces", 30) || "Pieces",
          low_stock_threshold: Number.isSafeInteger(Number(stock.low_stock_threshold)) ? Number(stock.low_stock_threshold) : 5
        };
      });
      return json({ success: true, products }, 200, origin);
    }

    // Add product and save its catalogue details.
    if (url.pathname === "/api/admin/products" && request.method === "POST") {
      const data = await readJson(request);
      if (!data) return json({ success: false, message: "Invalid JSON" }, 400, origin);
      const name = cleanString(data.name, 180);
      const sku = cleanString(data.sku, 80);
      const category = cleanString(data.category, 120);
      const description = cleanString(data.description, 5000);
      const imageUrl = cleanString(data.image_url, 2500000);
      const details = buildProductDetails(data);
      details.featured = Boolean(data.featured);
      const isActive = data.is_active === 0 || data.is_active === false ? 0 : 1;
      if (!validText(name, 180) || !validText(sku, 80)) {
        return json({ success: false, message: "Valid product name and SKU are required" }, 400, origin);
      }
      if ((imageUrl && !/^(https?:\/\/|data:image\/(jpeg|png|webp);base64,)/i.test(imageUrl))
          || JSON.stringify(details).length > 1800000) {
        return json({ success: false, message: "Invalid or oversized product fields/images" }, 400, origin);
      }
      try {
        const result = await env.DB.prepare(`
          INSERT INTO products (name, sku, category, description, image_url, is_active)
          VALUES (?, ?, ?, ?, ?, ?)
        `).bind(name, sku, category, description, imageUrl, isActive).run();
        const productId = Number(result.meta.last_row_id);
        await saveProductDetails(env, productId, details);
        const inventory = await readProductInventory(env);
        inventory[String(productId)] = {
          quantity: Math.max(0, Math.floor(Number(data.stock_quantity) || 0)),
          unit: cleanString(data.stock_unit || "Pieces", 30) || "Pieces",
          low_stock_threshold: 5
        };
        await writeSettingJson(env, "product_inventory", inventory);
        return json({ success: true, productId, message: "Product saved" }, 201, origin);
      } catch (error) {
        console.error("Product creation failed", error?.message || "unknown error");
        return json({ success: false, message: "Could not create product. Check that SKU is unique." }, 400, origin);
      }
    }

    // Update product.
    const productUpdateMatch = url.pathname.match(/^\/api\/admin\/products\/(\d+)$/);
    if (productUpdateMatch && request.method === "PUT") {
      const id = Number(productUpdateMatch[1]);
      const data = await readJson(request);
      if (!data) return json({ success: false, message: "Invalid JSON" }, 400, origin);
      const name = cleanString(data.name, 180);
      const sku = cleanString(data.sku, 80);
      const category = cleanString(data.category, 120);
      const description = cleanString(data.description, 5000);
      const imageUrl = cleanString(data.image_url, 2500000);
      const details = buildProductDetails(data);
      details.featured = Boolean(data.featured);
      const isActive = data.is_active === 0 || data.is_active === false ? 0 : 1;
      if (!Number.isSafeInteger(id) || id < 1 || !validText(name, 180) || !validText(sku, 80)) {
        return json({ success: false, message: "Valid product ID, name and SKU are required" }, 400, origin);
      }
      if ((imageUrl && !/^(https?:\/\/|data:image\/(jpeg|png|webp);base64,)/i.test(imageUrl))
          || JSON.stringify(details).length > 1800000) {
        return json({ success: false, message: "Invalid or oversized product fields/images" }, 400, origin);
      }
      try {
        const result = await env.DB.prepare(`
          UPDATE products SET name = ?, sku = ?, category = ?, description = ?, image_url = ?, is_active = ?
          WHERE id = ?
        `).bind(name, sku, category, description, imageUrl, isActive, id).run();
        if (!result.meta.changes) return json({ success: false, message: "Product not found" }, 404, origin);
        await saveProductDetails(env, id, details);
        const inventory = await readProductInventory(env);
        inventory[String(id)] = {
          quantity: Math.max(0, Math.floor(Number(data.stock_quantity) || 0)),
          unit: cleanString(data.stock_unit || "Pieces", 30) || "Pieces",
          low_stock_threshold: Number.isSafeInteger(Number(data.low_stock_threshold)) ? Math.max(0, Number(data.low_stock_threshold)) : 5
        };
        await writeSettingJson(env, "product_inventory", inventory);
        return json({ success: true, message: "Product updated" }, 200, origin);
      } catch (error) {
        console.error("Product update failed", error?.message || "unknown error");
        return json({ success: false, message: "Could not update product. Check that SKU is unique." }, 400, origin);
      }
    }

    // Permanently delete product and its catalogue details.
    const productPermanentDeleteMatch = url.pathname.match(/^\/api\/admin\/products\/(\d+)\/permanent$/);
    if (productPermanentDeleteMatch && request.method === "DELETE") {
      const id = Number(productPermanentDeleteMatch[1]);
      if (!Number.isSafeInteger(id) || id < 1) return json({ success: false, message: "Invalid product ID" }, 400, origin);
      const exists = await env.DB.prepare("SELECT id FROM products WHERE id = ? LIMIT 1").bind(id).first();
      if (!exists) return json({ success: false, message: "Product not found" }, 404, origin);
      try {
        await env.DB.batch([
          env.DB.prepare("DELETE FROM product_catalog_details WHERE product_id = ?").bind(id),
          env.DB.prepare("DELETE FROM products WHERE id = ?").bind(id)
        ]);
        const inventory = await readProductInventory(env);
        delete inventory[String(id)];
        await writeSettingJson(env, "product_inventory", inventory);
        return json({ success: true, message: "Product permanently deleted" }, 200, origin);
      } catch (error) {
        // Preserve order/enquiry/payment history: if a foreign-key relationship blocks
        // permanent deletion, unpublish the product instead of losing linked records.
        console.warn("Permanent product delete blocked; archiving product", id, error?.message || "unknown error");
        await env.DB.prepare("UPDATE products SET is_active = 0 WHERE id = ?").bind(id).run();
        return json({
          success: true,
          archived: true,
          message: "This product is linked to existing records. It has been hidden from the public catalogue; related history was preserved."
        }, 200, origin);
      }
    }

    // Soft-delete: retain the record but remove it from the public catalogue.
    if (productUpdateMatch && request.method === "DELETE") {
      const id = Number(productUpdateMatch[1]);
      if (!Number.isSafeInteger(id) || id < 1) return json({ success: false, message: "Invalid product ID" }, 400, origin);
      const result = await env.DB.prepare("UPDATE products SET is_active = 0 WHERE id = ?").bind(id).run();
      if (!result.meta.changes) return json({ success: false, message: "Product not found" }, 404, origin);
      return json({ success: true, message: "Product moved to draft" }, 200, origin);
    }

    // Category management is stored in site_settings; category values on products remain in products.category.
    if (url.pathname === "/api/admin/categories" && request.method === "GET") {
      const categories = await readProductCategories(env);
      const countsResult = await env.DB.prepare(`
        SELECT category AS name, COUNT(*) AS product_count FROM products
        WHERE category IS NOT NULL AND TRIM(category) <> '' GROUP BY category COLLATE NOCASE
      `).all();
      const counts = new Map((countsResult.results || []).map(x => [String(x.name).toLowerCase(), Number(x.product_count || 0)]));
      const known = new Set(categories.map(x => String(x.name || "").toLowerCase()));
      for (const row of countsResult.results || []) {
        const key = String(row.name || "").toLowerCase();
        if (key && !known.has(key)) {
          categories.push({ id: categories.reduce((m, x) => Math.max(m, Number(x.id) || 0), 0) + 1, name: row.name, description: "", is_active: 1 });
          known.add(key);
        }
      }
      await writeSettingJson(env, "product_categories", categories);
      return json({ success: true, categories: categories.map(x => ({ ...x, product_count: counts.get(String(x.name || "").toLowerCase()) || 0 })) }, 200, origin);
    }

    if (url.pathname === "/api/admin/categories" && request.method === "POST") {
      const data = await readJson(request);
      const name = cleanString(data?.name, 80);
      const description = cleanString(data?.description, 300);
      if (!validText(name, 80)) return json({ success: false, message: "Enter a category name (max 80 characters)" }, 400, origin);
      const categories = await readProductCategories(env);
      if (categories.some(x => String(x.name).toLowerCase() === name.toLowerCase())) return json({ success: false, message: "Category already exists" }, 409, origin);
      const categoryId = categories.reduce((m, x) => Math.max(m, Number(x.id) || 0), 0) + 1;
      categories.push({ id: categoryId, name, description, is_active: 1 });
      await writeSettingJson(env, "product_categories", categories);
      return json({ success: true, categoryId }, 201, origin);
    }

    const categoryMatch = url.pathname.match(/^\/api\/admin\/categories\/(\d+)$/);
    if (categoryMatch && request.method === "PATCH") {
      const id = Number(categoryMatch[1]);
      const data = await readJson(request);
      const name = cleanString(data?.name, 80);
      const description = cleanString(data?.description, 300);
      const active = data?.is_active === false || data?.is_active === 0 ? 0 : 1;
      if (!validText(name, 80)) return json({ success: false, message: "Invalid category details" }, 400, origin);
      const categories = await readProductCategories(env);
      const index = categories.findIndex(x => Number(x.id) === id);
      if (index < 0) return json({ success: false, message: "Category not found" }, 404, origin);
      if (categories.some((x, i) => i !== index && String(x.name).toLowerCase() === name.toLowerCase())) return json({ success: false, message: "Category name already exists" }, 409, origin);
      const oldName = categories[index].name;
      categories[index] = { ...categories[index], name, description, is_active: active };
      if (String(oldName).toLowerCase() !== name.toLowerCase()) {
        await env.DB.prepare("UPDATE products SET category = ? WHERE category = ?").bind(name, oldName).run();
      }
      await writeSettingJson(env, "product_categories", categories);
      return json({ success: true }, 200, origin);
    }

    if (categoryMatch && request.method === "DELETE") {
      const id = Number(categoryMatch[1]);
      const categories = await readProductCategories(env);
      const category = categories.find(x => Number(x.id) === id);
      if (!category) return json({ success: false, message: "Category not found" }, 404, origin);
      const used = await env.DB.prepare("SELECT COUNT(*) AS total FROM products WHERE category = ?").bind(category.name).first();
      if (Number(used?.total || 0) > 0) return json({ success: false, message: "This category is used by products. Reassign those products first." }, 409, origin);
      await writeSettingJson(env, "product_categories", categories.filter(x => Number(x.id) !== id));
      return json({ success: true }, 200, origin);
    }

    // Inventory is stored in site_settings because this D1 schema has no product_inventory table.
    if (url.pathname === "/api/admin/inventory" && request.method === "GET") {
      const result = await env.DB.prepare("SELECT id, name, sku, is_active FROM products ORDER BY name COLLATE NOCASE").all();
      const inventory = await readProductInventory(env);
      const rows = (result.results || []).map(p => {
        const stock = inventory[String(p.id)] || {};
        return { ...p, quantity: Number(stock.quantity || 0), unit: cleanString(stock.unit || "Pieces", 30) || "Pieces",
          low_stock_threshold: Number.isSafeInteger(Number(stock.low_stock_threshold)) ? Number(stock.low_stock_threshold) : 5 };
      });
      return json({ success: true, inventory: rows, summary: {
        totalUnits: rows.reduce((n, x) => n + Number(x.quantity || 0), 0),
        lowStock: rows.filter(x => Number(x.quantity) > 0 && Number(x.quantity) <= Number(x.low_stock_threshold)).length,
        outOfStock: rows.filter(x => Number(x.quantity) === 0).length
      } }, 200, origin);
    }

    const stockMatch = url.pathname.match(/^\/api\/admin\/inventory\/(\d+)$/);
    if (stockMatch && request.method === "PATCH") {
      const id = Number(stockMatch[1]);
      const data = await readJson(request);
      const quantity = Number(data?.quantity);
      const threshold = Number(data?.low_stock_threshold ?? 5);
      const unit = cleanString(data?.unit || "Pieces", 30) || "Pieces";
      if (!Number.isSafeInteger(id) || id < 1 || !Number.isSafeInteger(quantity) || quantity < 0 || !Number.isSafeInteger(threshold) || threshold < 0) {
        return json({ success: false, message: "Stock and low-stock threshold must be whole numbers zero or higher" }, 400, origin);
      }
      const exists = await env.DB.prepare("SELECT id FROM products WHERE id = ?").bind(id).first();
      if (!exists) return json({ success: false, message: "Product not found" }, 404, origin);
      const inventory = await readProductInventory(env);
      inventory[String(id)] = { quantity, unit, low_stock_threshold: threshold };
      await writeSettingJson(env, "product_inventory", inventory);
      return json({ success: true, message: "Stock updated" }, 200, origin);
    }

    if (url.pathname === "/api/admin/customers" && request.method === "GET") {



      const result = await env.DB.prepare(`



        SELECT id, name, email, phone, country, created_at



        FROM customers ORDER BY id DESC LIMIT 100



      `).all();



      return json({ success: true, customers: result.results || [] }, 200, origin);



    }







    return json({ success: false, message: "Admin API route not found" }, 404, origin);



  }







  return json({ success: false, message: "API route not found" }, 404, origin);



}







export default {



  async fetch(request, env) {



    const origin = request.headers.get("Origin") || "";



    try {



      return await handle(request, env, origin);



    } catch (error) {



      // Always return CORS headers so the browser shows a real error, not a CORS failure
      console.error("Unhandled error", error?.message || "unknown error");



      return json({ success: false, message: "Server error" }, 500, origin);



    }



  },



};