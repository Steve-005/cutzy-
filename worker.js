const ADMIN_EMAIL = "takedownmyidfr@gmail.com";

const corsHeaders = {
  "Content-Type": "application/json",
  "Access-Control-Allow-Origin": "https://steve-005.github.io",
  "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Reset-Secret",
  "Access-Control-Max-Age": "86400"
};

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: corsHeaders
  });
}

function base64url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

// PASSWORD HASHING

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2$100000$${base64url(salt)}$${base64url(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  try {
    const [algorithm, iterations, saltText, hashText] =
      stored.split("$");

    if (algorithm !== "pbkdf2" || Number(iterations) !== 100000) {
      return false;
    }

    const salt = Uint8Array.from(
      atob(
        saltText.replace(/-/g, "+").replace(/_/g, "/") +
        "=".repeat((4 - saltText.length % 4) % 4)
      ),
      c => c.charCodeAt(0)
    );

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations: 100000,
        hash: "SHA-256"
      },
      key,
      256
    );

    return base64url(new Uint8Array(bits)) === hashText;

  } catch {
    return false;
  }
}

// TOKEN HASHING

async function sha256(value) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

// SESSION CREATION

async function createSession(env, userId, role) {
  const token = base64url(
    crypto.getRandomValues(new Uint8Array(32))
  );

  const tokenHash = await sha256(token);

  const expires = new Date(
    Date.now() + 7 * 24 * 60 * 60 * 1000
  ).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions
    (token_hash, user_id, role, expires_at)
    VALUES (?, ?, ?, ?)
  `).bind(tokenHash, userId, role, expires).run();

  return token;
}

// AUTHENTICATION

async function authenticate(request, env, role) {
  const header = request.headers.get("Authorization") || "";

  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) return null;

  const tokenHash = await sha256(token);

  const session = await env.DB.prepare(`
    SELECT user_id, role
    FROM sessions
    WHERE token_hash = ?
    AND expires_at > ?
  `).bind(
    tokenHash,
    new Date().toISOString()
  ).first();

  if (!session || session.role !== role) {
    return null;
  }

  return session;
}

// MAIN REQUEST HANDLER

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (!env.DB) {
    return response({
      error: "Database unavailable"
    }, 503);
  }

  // HEALTH CHECK

  if (path === "/api/health") {
    return response({
      success: true,
      message: "CUTZY backend is running!",
      database: "Connected"
    });
  }

  // ADMIN SETUP

  if (path === "/api/admin/setup" && method === "POST") {

    if (!env.ADMIN_SETUP_KEY) {
      return response({
        error: "Setup not configured"
      }, 503);
    }

    const suppliedKey =
      request.headers.get("X-Setup-Key") || "";

    if (suppliedKey !== env.ADMIN_SETUP_KEY) {
      return response({
        error: "Unauthorized"
      }, 401);
    }

    const existing = await env.DB.prepare(
      "SELECT id FROM admins LIMIT 1"
    ).first();

    if (existing) {
      return response({
        error: "Admin already exists"
      }, 409);
    }

    const body = await request.json();

    if (
      typeof body.name !== "string" ||
      body.name.trim().length < 2 ||
      typeof body.password !== "string" ||
      body.password.length < 12
    ) {
      return response({
        error: "Name and password of at least 12 characters required"
      }, 400);
    }

    const passwordHash = await hashPassword(body.password);

    await env.DB.prepare(`
      INSERT INTO admins (name, email, password_hash)
      VALUES (?, ?, ?)
    `).bind(
      body.name.trim(),
      ADMIN_EMAIL,
      passwordHash
    ).run();

    return response({
      success: true,
      message: "CUTZY admin account created",
      email: ADMIN_EMAIL
    });
  }

  // ADMIN LOGIN

  if (path === "/api/admin/login" && method === "POST") {
    const body = await request.json();

    const admin = await env.DB.prepare(`
      SELECT * FROM admins WHERE email = ?
    `).bind(body.email).first();

    if (
      !admin ||
      !(await verifyPassword(
        body.password || "",
        admin.password_hash
      ))
    ) {
      return response({
        error: "Invalid credentials"
      }, 401);
    }

    const token = await createSession(
      env,
      admin.id,
      "admin"
    );

    return response({
      success: true,
      token,
      admin: {
        id: admin.id,
        name: admin.name,
        email: admin.email
      }
    });
  }

  // BARBER REGISTRATION

  if (path === "/api/barbers/register" && method === "POST") {
    const body = await request.json();

    if (
      typeof body.name !== "string" ||
      body.name.trim().length < 2 ||
      typeof body.email !== "string" ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email) ||
      typeof body.phone !== "string" ||
      !/^\+?[0-9]{10,15}$/.test(body.phone) ||
      typeof body.password !== "string" ||
      body.password.length < 12
    ) {
      return response({
        error: "Valid name, email, phone and password required"
      }, 400);
    }

    const passwordHash = await hashPassword(body.password);

    try {
      const result = await env.DB.prepare(`
        INSERT INTO barbers
        (
          name,
          phone,
          email,
          password_hash,
          experience,
          location,
          bio,
          status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
      `).bind(
        body.name.trim(),
        body.phone,
        body.email.toLowerCase(),
        passwordHash,
        Number.isInteger(body.experience) &&
        body.experience >= 0
          ? body.experience : 0,
        typeof body.location === "string"
          ? body.location.trim() : "",
        typeof body.bio === "string"
          ? body.bio.trim() : ""
      ).run();

      return response({
        success: true,
        message: "Registration submitted. Await admin approval.",
        barberId: result.meta.last_row_id,
        status: "pending"
      }, 201);

    } catch {
      return response({
        error: "Email or phone number already registered"
      }, 409);
    }
  }

  // BARBER LOGIN

  if (path === "/api/barbers/login" && method === "POST") {
    const body = await request.json();

    const barber = await env.DB.prepare(`
      SELECT * FROM barbers WHERE email = ?
    `).bind(body.email).first();

    if (
      !barber ||
      !(await verifyPassword(
        body.password || "",
        barber.password_hash
      ))
    ) {
      return response({
        error: "Invalid credentials"
      }, 401);
    }

    if (barber.status !== "approved") {
      return response({
        error: "Your account is awaiting admin approval",
        status: barber.status
      }, 403);
    }

    const token = await createSession(
      env,
      barber.id,
      "barber"
    );

    return response({
      success: true,
      token,
      barber: {
        id: barber.id,
        name: barber.name,
        status: barber.status
      }
    });
  }

  // PUBLIC BARBER LISTINGS

  if (path === "/api/barbers" && method === "GET") {
    const result = await env.DB.prepare(`
      SELECT id, name, photo_url, experience, location, bio
      FROM barbers
      WHERE status = 'approved'
      ORDER BY id DESC
    `).all();

    return response({
      success: true,
      barbers: result.results
    });
  }

  // BARBER PROFILE

  if (path === "/api/barbers/me" && method === "GET") {
    const barber = await authenticate(
      request,
      env,
      "barber"
    );

    if (!barber) {
      return response({
        error: "Barber authentication required"
      }, 401);
    }

    const profile = await env.DB.prepare(`
      SELECT
        id,
        name,
        email,
        phone,
        experience,
        location,
        bio,
        photo_url,
        status,
        created_at
      FROM barbers
      WHERE id = ?
    `).bind(barber.user_id).first();

    if (!profile) {
      return response({
        error: "Barber not found"
      }, 404);
    }

    return response({
      success: true,
      barber: profile
    });
  }

  // ADMIN: VIEW BARBERS

  if (path === "/api/admin/barbers" && method === "GET") {
    const admin = await authenticate(
      request,
      env,
      "admin"
    );

    if (!admin) {
      return response({
        error: "Admin access required"
      }, 401);
    }

    const result = await env.DB.prepare(`
      SELECT
        id,
        name,
        email,
        phone,
        experience,
        location,
        bio,
        status,
        created_at
      FROM barbers
      ORDER BY id DESC
    `).all();

    return response({
      success: true,
      barbers: result.results
    });
  }

  // ADMIN: APPROVE OR REJECT BARBER

  const statusMatch = path.match(
    /^\/api\/admin\/barbers\/(\d+)\/status$/
  );

  if (statusMatch && method === "PATCH") {
    const admin = await authenticate(
      request,
      env,
      "admin"
    );

    if (!admin) {
      return response({
        error: "Admin access required"
      }, 401);
    }

    const body = await request.json();

    if (
      !["approved", "rejected", "pending"].includes(body.status)
    ) {
      return response({
        error: "Invalid status"
      }, 400);
    }

    const result = await env.DB.prepare(`
      UPDATE barbers
      SET status = ?
      WHERE id = ?
    `).bind(
      body.status,
      Number(statusMatch[1])
    ).run();

    if (!result.meta.changes) {
      return response({
        error: "Barber not found"
      }, 404);
    }

    return response({
      success: true,
      message: "Barber status updated",
      status: body.status
    });
  }
    // TEMPORARY CUSTOMER PASSWORD RESET

  if (
    path === "/api/customers/reset-test-password" &&
    method === "POST"
  ) {
    const resetSecret = request.headers.get("X-Reset-Secret");

    if (!env.RESET_SECRET || resetSecret !== env.RESET_SECRET) {
      return response({
        error: "Unauthorized"
      }, 401);
    }

    const body = await request.json();

    if (
      typeof body.password !== "string" ||
      body.password.length < 12
    ) {
      return response({
        error: "Password must be at least 12 characters"
      }, 400);
    }

    const passwordHash = await hashPassword(body.password);

    const result = await env.DB.prepare(`
      UPDATE customers
      SET password_hash = ?
      WHERE id = 1
    `).bind(passwordHash).run();

    if (!result.meta.changes) {
      return response({
        error: "Customer not found"
      }, 404);
    }

    return response({
      success: true,
      message: "Test customer password reset successfully"
    });
  }

  // CUSTOMER REGISTRATION

  if (path === "/api/customers/register" && method === "POST") {
    const body = await request.json();

    if (
      typeof body.name !== "string" ||
      body.name.trim().length < 2 ||
      typeof body.phone !== "string" ||
      !/^\+?[0-9]{10,15}$/.test(body.phone) ||
      typeof body.password !== "string" ||
      body.password.length < 12
    ) {
      return response({
        error: "Valid name, phone and password of at least 12 characters required"
      }, 400);
    }

    const email =
      typeof body.email === "string" && body.email.trim()
        ? body.email.trim().toLowerCase()
        : null;

    if (
      email &&
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    ) {
      return response({
        error: "Invalid email address"
      }, 400);
    }

    const passwordHash = await hashPassword(body.password);

    try {
      const result = await env.DB.prepare(`
        INSERT INTO customers
        (name, phone, email, password_hash)
        VALUES (?, ?, ?, ?)
      `).bind(
        body.name.trim(),
        body.phone,
        email,
        passwordHash
      ).run();

      return response({
        success: true,
        message: "Customer registered successfully",
        customerId: result.meta.last_row_id
      }, 201);

    } catch {
      return response({
        error: "Phone number or email already registered"
      }, 409);
    }
  }

  // CUSTOMER LOGIN

  if (path === "/api/customers/login" && method === "POST") {
    const body = await request.json();

    const identifier =
      typeof body.identifier === "string"
        ? body.identifier.trim()
        : "";

    if (
      !identifier ||
      typeof body.password !== "string"
    ) {
      return response({
        error: "Identifier and password required"
      }, 400);
    }

    const customer = await env.DB.prepare(`
      SELECT * FROM customers
      WHERE phone = ? OR email = ?
    `).bind(
      identifier,
      identifier.toLowerCase()
    ).first();

    if (
      !customer ||
      !(await verifyPassword(
        body.password,
        customer.password_hash
      ))
    ) {
      return response({
        error: "Invalid credentials"
      }, 401);
    }

    const token = await createSession(
      env,
      customer.id,
      "customer"
    );

    return response({
      success: true,
      token,
      customer: {
        id: customer.id,
        name: customer.name,
        phone: customer.phone,
        email: customer.email
      }
    });
  }

  // CUSTOMER PROFILE

  if (path === "/api/customers/me" && method === "GET") {
    const customer = await authenticate(
      request,
      env,
      "customer"
    );

    if (!customer) {
      return response({
        error: "Customer authentication required"
      }, 401);
    }

    const profile = await env.DB.prepare(`
      SELECT id, name, phone, email, created_at
      FROM customers
      WHERE id = ?
    `).bind(customer.user_id).first();

    if (!profile) {
      return response({
        error: "Customer not found"
      }, 404);
    }

    return response({
      success: true,
      customer: profile
    });
  }
    // =====================================
  // CUTZY BARBER SERVICE APIs
  // =====================================

  // ADD SERVICE
  if (path === "/api/barbers/services" && method === "POST") {
    const barber = await authenticate(request, env, "barber");

    if (!barber) {
      return response({ error: "Barber authentication required" }, 401);
    }

    const body = await request.json();

    const serviceName = String(body.service_name || "").trim();
    const price = Number(body.price);

    if (!serviceName || !Number.isFinite(price) || price <= 0) {
      return response({ error: "Valid service name and price required" }, 400);
    }

    const result = await env.DB.prepare(`
      INSERT INTO services (barber_id, service_name, price)
      VALUES (?, ?, ?)
    `).bind(barber.user_id, serviceName, price).run();

    return response({
      success: true,
      message: "Service added successfully",
      service_id: result.meta.last_row_id
    }, 201);
  }

  // VIEW BARBER SERVICES
  if (path === "/api/barbers/services" && method === "GET") {
    const barber = await authenticate(request, env, "barber");

    if (!barber) {
      return response({ error: "Barber authentication required" }, 401);
    }

    const services = await env.DB.prepare(`
      SELECT id, barber_id, service_name, price
      FROM services
      WHERE barber_id = ?
      ORDER BY id DESC
    `).bind(barber.user_id).all();

    return response({
      success: true,
      services: services.results
    });
  }

  // UPDATE SERVICE
  if (path.match(/^\/api\/barbers\/services\/\d+$/) && method === "PUT") {
    const barber = await authenticate(request, env, "barber");

    if (!barber) {
      return response({ error: "Barber authentication required" }, 401);
    }

    const serviceId = Number(path.split("/").pop());
    const body = await request.json();

    const serviceName = String(body.service_name || "").trim();
    const price = Number(body.price);

    if (!serviceName || !Number.isFinite(price) || price <= 0) {
      return response({ error: "Valid service name and price required" }, 400);
    }

    const result = await env.DB.prepare(`
      UPDATE services
      SET service_name = ?, price = ?
      WHERE id = ? AND barber_id = ?
    `).bind(serviceName, price, serviceId, barber.user_id).run();

    if (!result.meta.changes) {
      return response({ error: "Service not found" }, 404);
    }

    return response({ success: true, message: "Service updated successfully" });
  }

  // DELETE SERVICE
  if (path.match(/^\/api\/barbers\/services\/\d+$/) && method === "DELETE") {
    const barber = await authenticate(request, env, "barber");

    if (!barber) {
      return response({ error: "Barber authentication required" }, 401);
    }

    const serviceId = Number(path.split("/").pop());

    const result = await env.DB.prepare(`
      DELETE FROM services
      WHERE id = ? AND barber_id = ?
    `).bind(serviceId, barber.user_id).run();

    if (!result.meta.changes) {
      return response({ error: "Service not found" }, 404);
    }

    return response({ success: true, message: "Service deleted successfully" });
  }

  // PUBLIC SERVICE LIST
  if (path === "/api/services" && method === "GET") {
    const services = await env.DB.prepare(`
      SELECT
        s.id,
        s.barber_id,
        s.service_name,
        s.price,
        b.name AS barber_name
      FROM services s
      JOIN barbers b ON b.id = s.barber_id
      WHERE b.status = 'approved'
      ORDER BY s.id DESC
    `).all();

    return response({
      success: true,
      services: services.results
    });
  }
    // =====================================
  // CUTZY BOOKING APIs
  // =====================================

  // CUSTOMER CREATE BOOKING
  if (path === "/api/bookings" && method === "POST") {

    const customer = await authenticate(
      request,
      env,
      "customer"
    );

    if (!customer) {
      return response({
        error: "Customer authentication required"
      }, 401);
    }

    const body = await request.json();

    const barberId = Number(body.barber_id);
    const serviceId = Number(body.service_id);
    const bookingDate = String(body.booking_date || "").trim();
    const bookingTime = String(body.booking_time || "").trim();
    const address = String(body.address || "").trim();
    const paymentMethod = String(body.payment_method || "").trim().toLowerCase();

    if (
      !Number.isInteger(barberId) ||
      barberId <= 0 ||
      !Number.isInteger(serviceId) ||
      serviceId <= 0 ||
      !bookingDate ||
      !bookingTime ||
      !address ||
      !["cash", "online"].includes(paymentMethod)
    ) {
      return response({
        error: "Please provide valid booking details"
      }, 400);
    }

    // CHECK BARBER AND SERVICE
    const service = await env.DB.prepare(`
      SELECT
        s.id,
        s.barber_id,
        s.price
      FROM services s
      JOIN barbers b ON b.id = s.barber_id
      WHERE s.id = ?
      AND s.barber_id = ?
      AND b.status = 'approved'
    `).bind(serviceId, barberId).first();

    if (!service) {
      return response({
        error: "Service not found or barber not approved"
      }, 404);
    }

    // GET COMMISSION RATE
    const commissionSettings = await env.DB.prepare(`
      SELECT commission_rate
      FROM commission_settings
      WHERE id = 1
    `).first();

    if (!commissionSettings) {
      return response({
        error: "Commission settings not found"
      }, 500);
    }

    const totalAmount = Number(service.price);
    const commissionRate = Number(commissionSettings.commission_rate);
    const commission = Number(
      (totalAmount * commissionRate / 100).toFixed(2)
    );

    // CREATE BOOKING
    const result = await env.DB.prepare(`
      INSERT INTO bookings (
        customer_id,
        barber_id,
        service_id,
        booking_date,
        booking_time,
        address,
        payment_method,
        total_amount,
        commission
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      customer.user_id,
      barberId,
      serviceId,
      bookingDate,
      bookingTime,
      address,
      paymentMethod,
      totalAmount,
      commission
    ).run();

    return response({
      success: true,
      message: "Booking created successfully",
      booking_id: result.meta.last_row_id,
      total_amount: totalAmount,
      commission: commission,
      commission_rate: commissionRate
    }, 201);
  }
    // =====================================
  // BARBER BOOKING MANAGEMENT APIs
  // =====================================

  // VIEW BARBER BOOKINGS
  if (path === "/api/barbers/bookings" && method === "GET") {

    const barber = await authenticate(
      request,
      env,
      "barber"
    );

    if (!barber) {
      return response({
        error: "Barber authentication required"
      }, 401);
    }

    const bookings = await env.DB.prepare(`
      SELECT
        bk.id,
        bk.customer_id,
        c.name AS customer_name,
        c.phone AS customer_phone,
        bk.barber_id,
        bk.service_id,
        s.service_name,
        bk.booking_date,
        bk.booking_time,
        bk.address,
        bk.payment_method,
        bk.status,
        bk.total_amount,
        bk.commission,
        bk.created_at
      FROM bookings bk
      JOIN customers c ON c.id = bk.customer_id
      JOIN services s ON s.id = bk.service_id
      WHERE bk.barber_id = ?
      ORDER BY bk.created_at DESC
    `).bind(barber.user_id).all();

    return response({
      success: true,
      bookings: bookings.results
    });
  }

  // ACCEPT BOOKING
  if (
    path.match(/^\/api\/barbers\/bookings\/\d+\/accept$/) &&
    method === "PUT"
  ) {

    const barber = await authenticate(
      request,
      env,
      "barber"
    );

    if (!barber) {
      return response({
        error: "Barber authentication required"
      }, 401);
    }

    const bookingId = Number(path.split("/")[4]);

    const result = await env.DB.prepare(`
      UPDATE bookings
      SET status = 'accepted'
      WHERE id = ?
      AND barber_id = ?
      AND status = 'pending'
    `).bind(
      bookingId,
      barber.user_id
    ).run();

    if (!result.meta.changes) {
      return response({
        error: "Pending booking not found"
      }, 404);
    }

    return response({
      success: true,
      message: "Booking accepted successfully"
    });
  }

  // REJECT BOOKING
  if (
    path.match(/^\/api\/barbers\/bookings\/\d+\/reject$/) &&
    method === "PUT"
  ) {

    const barber = await authenticate(
      request,
      env,
      "barber"
    );

    if (!barber) {
      return response({
        error: "Barber authentication required"
      }, 401);
    }

    const bookingId = Number(path.split("/")[4]);

    const result = await env.DB.prepare(`
      UPDATE bookings
      SET status = 'rejected'
      WHERE id = ?
      AND barber_id = ?
      AND status = 'pending'
    `).bind(
      bookingId,
      barber.user_id
    ).run();

    if (!result.meta.changes) {
      return response({
        error: "Pending booking not found"
      }, 404);
    }

    return response({
      success: true,
      message: "Booking rejected successfully"
    });
  }

// COMPLETE BOOKING
if (
  path.match(/^\/api\/barbers\/bookings\/\d+\/complete$/) &&
  method === "PUT"
) {

  const barber = await authenticate(
    request,
    env,
    "barber"
  );

  if (!barber) {
    return response({
      error: "Barber authentication required"
    }, 401);
  }

  const bookingId = Number(path.split("/")[4]);

  const result = await env.DB.prepare(`
    UPDATE bookings
    SET status = 'completed'
    WHERE id = ?
    AND barber_id = ?
    AND status = 'accepted'
  `).bind(
    bookingId,
    barber.user_id
  ).run();

  if (!result.meta.changes) {
    return response({
      error: "Accepted booking not found"
    }, 404);
  }

  return response({
    success: true,
    message: "Booking completed successfully"
  });
}
  // CUSTOMER BOOKING HISTORY
  if (path === "/api/bookings" && method === "GET") {

    const customer = await authenticate(
      request,
      env,
      "customer"
    );

    if (!customer) {
      return response({
        success: false,
        error: "Customer authentication required"
      }, 401);
    }

    const bookings = await env.DB.prepare(`
      SELECT
        b.id,
        b.booking_date,
        b.booking_time,
        b.status,
        b.total_amount,
        b.payment_method,
        b.address,
        s.service_name,
        b.barber_id,
        br.name AS barber_name
      FROM bookings b
      LEFT JOIN services s ON b.service_id = s.id
      LEFT JOIN barbers br ON b.barber_id = br.id
      WHERE b.customer_id = ?
      ORDER BY b.id DESC
    `).bind(customer.user_id).all();

    return response({
      success: true,
      bookings: bookings.results
    });
  }

 // ADMIN: VIEW ALL BOOKINGS

if (path === "/api/admin/bookings" && method === "GET") {
  const admin = await authenticate(
    request,
    env,
    "admin"
  );

  if (!admin) {
    return response({
      error: "Admin access required"
    }, 401);
  }

  const result = await env.DB.prepare(`
    SELECT
      bk.id,
      bk.customer_id,
      c.name AS customer_name,
      c.phone AS customer_phone,
      bk.barber_id,
      br.name AS barber_name,
      bk.service_id,
      s.service_name AS service_name,
      bk.booking_date,
      bk.booking_time,
      bk.address,
      bk.payment_method,
      bk.status,
      bk.total_amount,
      bk.commission,
      bk.created_at
    FROM bookings bk
    LEFT JOIN customers c ON bk.customer_id = c.id
    LEFT JOIN barbers br ON bk.barber_id = br.id
    LEFT JOIN services s ON bk.service_id = s.id
    ORDER BY bk.id DESC
  `).all();

  return response({
    success: true,
    bookings: result.results
  });
}
  // ADMIN: COMMISSION REPORTS

  if (path === "/api/admin/commission-reports" && method === "GET") {

    const admin = await authenticate(
      request,
      env,
      "admin"
    );

    if (!admin) {
      return response({
        error: "Admin access required"
      }, 401);
    }

    const summary = await env.DB.prepare(`
      SELECT
        COUNT(*) AS total_bookings,
        SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_bookings,
        SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) AS rejected_bookings,
        COALESCE(SUM(
          CASE WHEN status = 'completed'
          THEN commission ELSE 0 END
        ), 0) AS commission_generated
      FROM bookings
    `).first();

    const collected = await env.DB.prepare(`
      SELECT COALESCE(SUM(st.amount), 0) AS commission_collected
      FROM settlements st
      INNER JOIN bookings bk ON bk.id = st.booking_id
      WHERE st.status IN ('settled', 'verified')
      AND bk.status = 'completed'
    `).first();

    const barberReports = await env.DB.prepare(`
      SELECT
        br.id AS barber_id,
        br.name AS barber_name,
        COUNT(bk.id) AS total_bookings,
        SUM(CASE WHEN bk.status = 'completed' THEN 1 ELSE 0 END) AS completed_bookings,
        COALESCE(SUM(
          CASE WHEN bk.status = 'completed'
          THEN bk.commission ELSE 0 END
        ), 0) AS commission_generated,

        COALESCE((
          SELECT SUM(st.amount)
          FROM settlements st
          INNER JOIN bookings sb ON sb.id = st.booking_id
          WHERE st.barber_id = br.id
          AND st.status IN ('settled', 'verified')
          AND sb.status = 'completed'
        ), 0) AS commission_collected

      FROM barbers br
      LEFT JOIN bookings bk ON bk.barber_id = br.id
      GROUP BY br.id, br.name
      ORDER BY br.name
    `).all();

    const commissionCollected = Number(
      collected.commission_collected || 0
    );

    const reports = barberReports.results.map(barber => ({
      ...barber,
      pending_commission:
        Number(barber.commission_generated || 0) -
        Number(barber.commission_collected || 0)
    }));

    return response({
      success: true,
      summary: {
        total_bookings: Number(summary.total_bookings || 0),
        completed_bookings: Number(summary.completed_bookings || 0),
        rejected_bookings: Number(summary.rejected_bookings || 0),
        commission_generated: Number(summary.commission_generated || 0),
        commission_collected: commissionCollected,
        pending_commission:
          Number(summary.commission_generated || 0) -
          commissionCollected
      },
      barberReports: reports
    });
  }
  // BARBER PAYMENT SUMMARY

if (
  path === "/api/barbers/payment-summary" &&
  method === "GET"
) {

  const barber = await authenticate(
    request,
    env,
    "barber"
  );

  if (!barber) {
    return response({
      success: false,
      error: "Barber authentication required"
    }, 401);
  }

  // TOTAL COMMISSION FROM COMPLETED BOOKINGS

  const commissionResult = await env.DB.prepare(`
    SELECT COALESCE(SUM(commission), 0) AS total_commission
    FROM bookings
    WHERE barber_id = ?
    AND status = 'completed'
  `).bind(barber.user_id).first();

  // TOTAL COMMISSION ALREADY PAID

  const paidResult = await env.DB.prepare(`
    SELECT COALESCE(SUM(st.amount), 0) AS amount_paid
    FROM settlements st
    INNER JOIN bookings bk
      ON bk.id = st.booking_id
    WHERE st.barber_id = ?
    AND st.settlement_type = 'commission'
    AND st.status IN ('settled', 'verified')
    AND bk.status = 'completed'
  `).bind(barber.user_id).first();

  // SETTLEMENT HISTORY

  const historyResult = await env.DB.prepare(`
    SELECT
      st.id,
      st.booking_id,
      st.amount,
      st.status,
      st.settled_at,
      st.created_at
    FROM settlements st
    INNER JOIN bookings bk
      ON bk.id = st.booking_id
    WHERE st.barber_id = ?
    AND st.settlement_type = 'commission'
    AND bk.status = 'completed'
    ORDER BY st.id DESC
  `).bind(barber.user_id).all();

  const totalCommission = Number(
    commissionResult.total_commission || 0
  );

  const amountPaid = Number(
    paidResult.amount_paid || 0
  );

  const remainingBalance =
    totalCommission - amountPaid;

  return response({
    success: true,
    totalCommission,
    amountPaid,
    remainingBalance,
    history: historyResult.results
  });

}
  // UNKNOWN API ROUTE

  if (path.startsWith("/api/")) {
    return response({
      error: "API endpoint not found"
    }, 404);
  }

  // EXISTING WEBSITE

  if (env.ASSETS) {
    return env.ASSETS.fetch(request);
  }

  return new Response("CUTZY backend is running!");
}

// CLOUDFLARE WORKER ENTRY POINT

export default {
  async fetch(request, env) {

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders
      });
    }

    try {
      return await handle(request, env);

    } catch (error) {
      console.error(
        "CUTZY API ERROR:",
        error.stack || error.message || error
      );

      return response({
        error: "Internal server error",
        details: error.message || String(error)
      }, 500);
    }
  }
};
