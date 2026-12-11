using Microsoft.Data.Sqlite;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// ============================================================
// SERVIDOR VÍCTIMA CTF — Vulnerable intencionalmente
// ============================================================

// Ruta principal
app.MapGet("/", () => Results.Redirect("/Login.aspx"));

// ============================================================
// LOGIN.ASPX — Vulnerable a SQLi y con credenciales débiles
// ============================================================
app.MapGet("/Login.aspx", () => Results.Content(GetLoginPage(), "text/html"));

app.MapPost("/Login.aspx", async (HttpContext ctx) =>
{
    var form = await ctx.Request.ReadFormAsync();
    string username = form["username"].ToString();
    string password = form["password"].ToString();
    string clientIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    // --- VULNERABILIDAD 1: SQL Injection (sin parametrizar) ---
    string connStr = "Data Source=/app/users.db";
    using var conn = new SqliteConnection(connStr);
    conn.Open();

    // Query vulnerable a SQLi
    string query = $"SELECT * FROM users WHERE username='{username}' AND password='{password}'";
    using var cmd = new SqliteCommand(query, conn);
    using var reader = cmd.ExecuteReader();

    if (reader.Read())
    {
        string fullName = reader["full_name"].ToString() ?? "";
        string email = reader["email"].ToString() ?? "";
        string role = username == "admin" ? "Administrator" : "User";

        // Guardar sesión en cookie (vulnerable: sin HttpOnly, sin SameSite)
        ctx.Response.Cookies.Append("session_user", username, new CookieOptions
        {
            HttpOnly = false,  // VULNERABLE: accesible via JS
            Secure = false,
            Expires = DateTimeOffset.UtcNow.AddHours(8)
        });
        ctx.Response.Cookies.Append("session_role", role, new CookieOptions { HttpOnly = false });

        return Results.Content(GetDashboardPage(username, fullName, email, role, clientIp), "text/html");
    }
    else
    {
        return Results.Content(GetLoginPage("❌ Credenciales incorrectas. Intente de nuevo."), "text/html");
    }
});

// ============================================================
// ADMIN PANEL — Solo para admin
// ============================================================
app.MapGet("/admin", (HttpContext ctx) =>
{
    string user = ctx.Request.Cookies["session_user"] ?? "";
    string role = ctx.Request.Cookies["session_role"] ?? "";

    if (role != "Administrator")
        return Results.Redirect("/Login.aspx");

    return Results.Content(GetAdminPage(), "text/html");
});

// ============================================================
// VULNERABILIDAD 2: LFI — Lectura de archivos del servidor
// ============================================================
app.MapGet("/view", (HttpContext ctx) =>
{
    string file = ctx.Request.Query["file"].ToString();
    // LFI vulnerable: no hay sanitización de path
    try
    {
        string content = System.IO.File.ReadAllText(file);
        return Results.Content($"<pre>{System.Net.WebUtility.HtmlEncode(content)}</pre>", "text/html");
    }
    catch (Exception ex)
    {
        return Results.Content($"<pre>Error: {ex.Message}</pre>", "text/html");
    }
});

// ============================================================
// VULNERABILIDAD 3: RCE — Command injection en ping
// ============================================================
app.MapGet("/ping", async (HttpContext ctx) =>
{
    string host = ctx.Request.Query["host"].ToString();
    // VULNERABLE: inyección de comandos
    var proc = new System.Diagnostics.Process
    {
        StartInfo = new System.Diagnostics.ProcessStartInfo
        {
            FileName = "/bin/bash",
            Arguments = $"-c \"ping -c 2 {host}\"",  // Sin sanitización
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        }
    };
    proc.Start();
    string output = await proc.StandardOutput.ReadToEndAsync();
    string error = await proc.StandardError.ReadToEndAsync();
    return Results.Content($"<pre>{output}{error}</pre>", "text/html");
});

// ============================================================
// VULNERABILIDAD 4: Endpoint que expone la DB completa
// ============================================================
app.MapGet("/api/users", (HttpContext ctx) =>
{
    // "API interna" sin autenticación
    string connStr = "Data Source=/app/users.db";
    using var conn = new SqliteConnection(connStr);
    conn.Open();
    using var cmd = new SqliteCommand("SELECT * FROM users", conn);
    using var reader = cmd.ExecuteReader();
    var users = new System.Text.StringBuilder();
    users.AppendLine("[");
    while (reader.Read())
    {
        users.AppendLine($"  {{\"id\":{reader["id"]},\"username\":\"{reader["username"]}\",\"password\":\"{reader["password"]}\",\"email\":\"{reader["email"]}\",\"full_name\":\"{reader["full_name"]}\",\"phone\":\"{reader["phone"]}\"}}");
    }
    users.AppendLine("]");
    return Results.Content(users.ToString(), "application/json");
});

// ============================================================
// UPLOAD — Vulnerable: sin validación de tipo de archivo
// ============================================================
app.MapPost("/upload", async (HttpContext ctx) =>
{
    var form = await ctx.Request.ReadFormAsync();
    var file = form.Files["file"];
    if (file != null)
    {
        string uploadPath = Path.Combine("/app/uploads", file.FileName);
        Directory.CreateDirectory("/app/uploads");
        using var stream = System.IO.File.Create(uploadPath);
        await file.CopyToAsync(stream);
        return Results.Content($"<p>✅ Archivo subido: /uploads/{file.FileName}</p>", "text/html");
    }
    return Results.Content(GetUploadPage(), "text/html");
});

app.MapGet("/upload", () => Results.Content(GetUploadPage(), "text/html"));

// Servir archivos subidos (webshells incluidas)
app.MapGet("/uploads/{filename}", async (HttpContext ctx, string filename) =>
{
    string path = Path.Combine("/app/uploads", filename);
    if (System.IO.File.Exists(path))
    {
        string content = await System.IO.File.ReadAllTextAsync(path);
        return Results.Content(content, "text/plain");
    }
    return Results.NotFound();
});

var port = Environment.GetEnvironmentVariable("PORT") ?? "80";
var url = Environment.GetEnvironmentVariable("ASPNETCORE_URLS") ?? $"http://0.0.0.0:{port}";
app.Run(url);

// ============================================================
// PÁGINAS HTML
// ============================================================

static string GetLoginPage(string error = "") => $@"
<!DOCTYPE html>
<html>
<head>
    <title>CompanyPortal — Login</title>
    <style>
        body {{ font-family: Arial, sans-serif; background: #1a1a2e; display:flex; justify-content:center; align-items:center; height:100vh; margin:0; }}
        .container {{ background: white; padding: 40px; border-radius: 10px; width: 350px; box-shadow: 0 10px 30px rgba(0,0,0,0.3); }}
        h2 {{ color: #16213e; text-align:center; margin-bottom: 20px; }}
        input {{ width: 100%; padding: 10px; margin: 8px 0; border: 1px solid #ddd; border-radius: 5px; box-sizing:border-box; }}
        button {{ width: 100%; padding: 12px; background: #0f3460; color: white; border: none; border-radius: 5px; cursor: pointer; font-size: 16px; }}
        button:hover {{ background: #16213e; }}
        .error {{ color: red; text-align:center; margin-bottom:10px; font-size:14px; }}
        .hint {{ color: #888; font-size: 12px; text-align:center; margin-top:15px; }}
    </style>
</head>
<body>
    <div class='container'>
        <h2>🔐 CompanyPortal</h2>
        <div class='error'>{error}</div>
        <form method='POST' action='/Login.aspx'>
            <input type='text' name='username' placeholder='Usuario' required />
            <input type='password' name='password' placeholder='Contraseña' required />
            <button type='submit'>Iniciar Sesión</button>
        </form>
        <div class='hint'>v2.1.4 — Internal Portal</div>
    </div>
</body>
</html>";

static string GetDashboardPage(string username, string fullName, string email, string role, string ip) => $@"
<!DOCTYPE html>
<html>
<head>
    <title>CompanyPortal — Dashboard</title>
    <style>
        body {{ font-family: Arial, sans-serif; background: #f0f2f5; margin: 0; padding: 20px; }}
        .header {{ background: #0f3460; color: white; padding: 15px 30px; border-radius: 10px; display:flex; justify-content:space-between; align-items:center; }}
        .card {{ background: white; padding: 25px; border-radius: 10px; margin-top: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .badge {{ background: #e94560; padding: 4px 10px; border-radius: 15px; font-size: 12px; }}
        a {{ color: #0f3460; }}
    </style>
</head>
<body>
    <div class='header'>
        <h2>🏢 CompanyPortal</h2>
        <div>Bienvenido, <strong>{fullName}</strong> <span class='badge'>{role}</span></div>
    </div>
    <div class='card'>
        <h3>Mi Perfil</h3>
        <p><strong>Usuario:</strong> {username}</p>
        <p><strong>Email:</strong> {email}</p>
        <p><strong>Rol:</strong> {role}</p>
        <p><strong>Tu IP:</strong> {ip}</p>
    </div>
    <div class='card'>
        <h3>Herramientas del Sistema</h3>
        <p>🔧 <a href='/ping?host=127.0.0.1'>Network Ping Tool</a></p>
        <p>📁 <a href='/view?file=/etc/hostname'>View System Files</a></p>
        <p>📤 <a href='/upload'>File Upload</a></p>
        {(role == "Administrator" ? "<p>⚙️ <a href='/admin'>Panel de Administración</a></p>" : "")}
    </div>
</body>
</html>";

static string GetAdminPage() => $@"
<!DOCTYPE html>
<html>
<head><title>Admin Panel</title>
<style>body{{font-family:Arial;background:#1a1a2e;color:white;padding:30px;}} table{{width:100%;border-collapse:collapse;margin-top:20px;}} th,td{{padding:10px;border:1px solid #444;text-align:left;}} th{{background:#0f3460;}}</style>
</head>
<body>
    <h1>⚙️ Panel de Administración</h1>
    <p>🚨 FLAG: <strong>CTF{{4dm1n_4cc3ss_0bt41n3d_success}}</strong></p>
    <h3>Usuarios del Sistema</h3>
    <table>
        <tr><th>ID</th><th>Usuario</th><th>Password</th><th>Email</th><th>Nombre</th><th>Teléfono</th></tr>
        <tr><td>1</td><td>admin</td><td>P@ssw0rd123!</td><td>admin@company.com</td><td>Admin User</td><td>555-0001</td></tr>
        <tr><td>2</td><td>jdoe</td><td>Summer2024!</td><td>john.doe@company.com</td><td>John Doe</td><td>555-0002</td></tr>
        <tr><td>3</td><td>msmith</td><td>Qwerty#2024</td><td>mary.smith@company.com</td><td>Mary Smith</td><td>555-0003</td></tr>
        <tr><td>4</td><td>rjones</td><td>Monday!99</td><td>robert.jones@company.com</td><td>Robert Jones</td><td>555-0004</td></tr>
        <tr><td>5</td><td>lbrown</td><td>Chocolate1!</td><td>lisa.brown@company.com</td><td>Lisa Brown</td><td>555-0005</td></tr>
    </table>
</body>
</html>";

static string GetUploadPage() => @"
<!DOCTYPE html>
<html>
<head><title>Upload</title></head>
<body>
    <h2>📤 Subir Archivo</h2>
    <form method='POST' action='/upload' enctype='multipart/form-data'>
        <input type='file' name='file' />
        <button type='submit'>Subir</button>
    </form>
</body>
</html>";
