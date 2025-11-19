namespace EntraLoginUI.Options
{
    public sealed class JwtOptions
    {
        public string Issuer { get; set; } = "";
        public string Audience { get; set; } = "";
        public int ExpiresMinutes { get; set; } = 10;
        public string SigningKey { get; set; } = ""; // comes from user-secrets
    }
}
