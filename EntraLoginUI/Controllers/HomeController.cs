using EntraLoginUI.Options;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace YourNamespace.Controllers
{
    [Authorize]
    public class HomeController : Controller
    {
        public IActionResult Index()
        {
            var model = new
            {
                Name = User.Identity?.Name,
                Claims = User.Claims.Select(c => new { c.Type, c.Value }).ToList()
            };
            return View(model);
        }

        [AllowAnonymous]
        public IActionResult Public() => Content("This is a public page. Go to / to trigger sign-in.");

        public async Task<IActionResult> SignOutApp()
        {
            // 1) Clear local auth cookie (no OIDC backchannel calls)
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

            // 2) Redirect browser to Entra logout + come back to us
            var tenant = "f99c1bcc-da9b-4051-ad2d-812bdb9bc8cb"; // your tenant id
            var returnUrl = Url.Action("SignedOut", "Home", null, Request.Scheme) ?? "/";

            var logoutUrl =
                $"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/logout" +
                $"?post_logout_redirect_uri={Uri.EscapeDataString(returnUrl)}";

            return Redirect(logoutUrl);
        }

        // Optional landing after MS logout
        [HttpGet]
        [AllowAnonymous]
        public IActionResult SignedOut()
        {
            // You are fully signed out here (local cookie cleared, MS session ended)
            return RedirectToAction("Public", "Home"); // or Redirect("/")
        }

        [ValidateAntiForgeryToken]
        [HttpPost]
        public IActionResult GenerateToken()
        {
            // Ensure user is signed in (your global auth policy already does this)
            var user = User;
            var userName = user.Identity?.Name ?? "unknown";

            // Prefer Entra object id (oid) if present
            var oid = user.FindFirstValue("oid")
                      ?? user.FindFirstValue("http://schemas.microsoft.com/identity/claims/objectidentifier")
                      ?? "";

            if (string.IsNullOrWhiteSpace(oid))
                return BadRequest("Missing user object id (oid) claim.");

            var opts = _jwtOptions.Value;
            if (string.IsNullOrWhiteSpace(opts.SigningKey))
                return StatusCode(500, "JWT signing key not configured.");

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(opts.SigningKey));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var claims = new List<Claim>
            {
                new(JwtRegisteredClaimNames.Sub, userName),  
                new("oid", oid),
                new(JwtRegisteredClaimNames.UniqueName, userName)
                // Add your own app/role claims here if you like, e.g.: new("role", "Admin")
            };

            var now = DateTime.UtcNow;
            var token = new JwtSecurityToken(
                issuer: opts.Issuer,
                audience: opts.Audience,
                claims: claims,
                notBefore: now,
                expires: now.AddMinutes(opts.ExpiresMinutes),
                signingCredentials: creds);

            var jwt = new JwtSecurityTokenHandler().WriteToken(token);
            return Json(new { token = jwt });
        }

        // constructor to receive options (add this to your controller)
        private readonly IOptions<JwtOptions> _jwtOptions;
        public HomeController(IOptions<JwtOptions> jwtOptions)
        {
            _jwtOptions = jwtOptions;
        }

        /// <summary>
        /// Generate JWT
        /// </summary>
        /// <param name="currentUserId"></param>
        /// <returns></returns>
        //public virtual string JwtTokenGenerator(string currentUserId)
        //{

        //    if (string.IsNullOrEmpty(currentUserId))
        //    {
        //        throw new ArgumentException("Username cannot be null or empty", nameof(currentUserId));
        //    }
        //    string token = string.Empty;
        //    var securityKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(OpenshiftConfig.SigningKey));
        //    var credentials = new SigningCredentials(securityKey, SecurityAlgorithms.HmacSha256);

        //    var oid = User.GetObjectId()
        //        ?? User.FindFirstValue("oid")
        //        ?? User.FindFirstValue("http://schemas.microsoft.com/identity/claims/objectidentifier");

        //    var claims = new List<Claim>
        //    {
        //        new(JwtRegisteredClaimNames.Sub, currentUserId),
        //        new("oid", oid)
        //    };

        //    var securityToken = new JwtSecurityToken(
        //        issuer: CommonConstants.DriveApiIssuerCaRT,
        //        audience: CommonConstants.DriveApiAudienceCaRT,
        //        claims: claims,
        //        expires: DateTime.UtcNow.AddMinutes(10),
        //        signingCredentials: credentials);

        //    token = new JwtSecurityTokenHandler().WriteToken(securityToken);
        //    return token;
        //}
    }
}