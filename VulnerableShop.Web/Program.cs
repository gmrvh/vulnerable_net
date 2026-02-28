using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc;
using VulnerableShop.Data;
using VulnerableShop.Core.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container
builder.Services.AddControllersWithViews(options =>
{
    // VULNERABLE: Disable anti-forgery token validation globally
    options.Filters.Add(new IgnoreAntiforgeryTokenAttribute());
})
    .AddRazorRuntimeCompilation() // For hot reload during development
    .AddNewtonsoftJson(options =>
    {
        // VULNERABLE: Enable type name handling for deserialization attacks
        options.SerializerSettings.TypeNameHandling = Newtonsoft.Json.TypeNameHandling.All;
    })
    .AddXmlSerializerFormatters(); // VULNERABLE: Enable XML processing for XXE

// Register vulnerable services
builder.Services.AddSingleton<AuthenticationService>();
builder.Services.AddSingleton<CryptoService>();
builder.Services.AddSingleton<TokenService>();
builder.Services.AddSingleton<SessionService>();

// VULNERABLE: Weak session configuration
builder.Services.AddSession(options =>
{
    options.IdleTimeout = TimeSpan.FromHours(24); // Long session timeout
    options.Cookie.HttpOnly = false; // VULNERABLE: Session cookie accessible via JavaScript
    options.Cookie.SecurePolicy = CookieSecurePolicy.None; // VULNERABLE: No HTTPS requirement
    options.Cookie.SameSite = SameSiteMode.None; // VULNERABLE: No CSRF protection
});

// Database configuration
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlServer(
        builder.Configuration.GetConnectionString("DefaultConnection"),
        sqlOptions => sqlOptions.EnableRetryOnFailure()
    )
);

// VULNERABLE: CORS policy - allows all origins
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowAll", policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader();
    });
});

var app = builder.Build();

// VULNERABLE: Detailed error pages in all environments
app.UseDeveloperExceptionPage(); // Shows stack traces and sensitive info

app.UseStaticFiles();

app.UseRouting();

// VULNERABLE: CORS enabled
app.UseCors("AllowAll");

// VULNERABLE: No authentication middleware
// app.UseAuthentication(); // Intentionally commented out

// VULNERABLE: No authorization middleware
// app.UseAuthorization(); // Intentionally commented out

// VULNERABLE: Session before authentication
app.UseSession();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

// VULNERABLE: Additional routes for attack vectors
app.MapControllerRoute(
    name: "admin",
    pattern: "admin/{action=Index}",
    defaults: new { controller = "Admin" });

// Seed database with initial data
using (var scope = app.Services.CreateScope())
{
    var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
    try
    {
        // VULNERABLE: Auto-migration in production
        context.Database.Migrate();
        Console.WriteLine("Database migrated successfully");
    }
    catch (Exception ex)
    {
        // VULNERABLE: Logging sensitive error details
        Console.WriteLine($"Migration error: {ex.Message}\n{ex.StackTrace}");
    }
}

// VULNERABLE: Exposing server information
Console.WriteLine("==============================================");
Console.WriteLine("VulnerableShop - Intentionally Vulnerable Web Application");
Console.WriteLine("==============================================");
Console.WriteLine($"Environment: {app.Environment.EnvironmentName}");
Console.WriteLine($"Server: {Environment.MachineName}");
Console.WriteLine($"User: {Environment.UserName}");
Console.WriteLine($"Working Directory: {Directory.GetCurrentDirectory()}");
Console.WriteLine("==============================================");
Console.WriteLine("VULNERABILITIES INCLUDED:");
Console.WriteLine("- SQL Injection (multiple endpoints)");
Console.WriteLine("- XSS (Reflected, Stored, DOM-based)");
Console.WriteLine("- CSRF (no tokens)");
Console.WriteLine("- Command Injection (Admin panel)");
Console.WriteLine("- Path Traversal (File operations)");
Console.WriteLine("- IDOR (Insecure Direct Object References)");
Console.WriteLine("- Authentication Bypass");
Console.WriteLine("- Mass Assignment");
Console.WriteLine("- Price Manipulation");
Console.WriteLine("- Session Hijacking");
Console.WriteLine("- Information Disclosure");
Console.WriteLine("- No Authorization Checks");
Console.WriteLine("- Insecure Deserialization");
Console.WriteLine("- SSRF (Server-Side Request Forgery)");
Console.WriteLine("- Open Redirect");
Console.WriteLine("- Weak Password Policy");
Console.WriteLine("- Plaintext Password Storage");
Console.WriteLine("- Exposed Admin Panel");
Console.WriteLine("==============================================");
Console.WriteLine("Default Admin Credentials:");
Console.WriteLine("Username: admin");
Console.WriteLine("Password: admin123");
Console.WriteLine("==============================================");

app.Run();
