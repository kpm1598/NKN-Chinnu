using Itachi.Service;

namespace Itachi.Tests;

/// <summary>secret.import must be no more powerful than secret.set: same allowlist, no internal names, no aliases, and values never surface in errors or logs.</summary>
public class SecretImportTests : IDisposable
{
    readonly string _dir = Path.Combine(Path.GetTempPath(), "itachi-secrets-" + Guid.NewGuid().ToString("n"));
    readonly Secrets _secrets;
    public SecretImportTests() => _secrets = new Secrets(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }
    static Func<string, EnvironmentVariableTarget, string?> Env(string? user, string? process = null) =>
        (_, target) => target == EnvironmentVariableTarget.User ? user : process;

    [Theory]
    [InlineData("gemini")] [InlineData("ai.openai")] [InlineData("ai.anthropic")] [InlineData("ai.openrouter")]
    [InlineData("ai.groq")] [InlineData("ai.custom")] [InlineData("google.client")] [InlineData("google.secret")]
    [InlineData("github")] [InlineData("cloud")]
    public void Every_allowlisted_credential_can_be_imported(string name)
    {
        _secrets.Import(name, "MY_KEY", Env("  s3cr3t-value  "));
        Assert.Equal("s3cr3t-value", _secrets.Get(name)); // stored trimmed
    }

    [Theory]
    [InlineData("google.refresh")] [InlineData("google.scopes")] [InlineData("phone")] [InlineData("evil")]
    [InlineData("gemini!")] [InlineData("/gemini")] [InlineData(" gemini")] [InlineData("GEMINI")] [InlineData("")]
    [InlineData("../gemini")] [InlineData(null)]
    public void Internal_alias_and_unknown_names_are_rejected(string? name) =>
        Assert.Throws<ArgumentException>(() => _secrets.Import(name, "MY_KEY", Env("value")));

    [Fact]
    public void A_rejected_import_leaves_the_internal_secret_untouched()
    {
        _secrets.Set("google.refresh", "original-refresh");
        Assert.Throws<ArgumentException>(() => _secrets.Import("google.refresh", "MY_KEY", Env("attacker-value")));
        Assert.Equal("original-refresh", _secrets.Get("google.refresh"));
    }

    [Theory]
    [InlineData("")] [InlineData("A B")] [InlineData("A=B")] [InlineData("1ABC")] [InlineData("A-B")] [InlineData(null)]
    public void Invalid_variable_names_are_rejected(string? variable) =>
        Assert.Throws<ArgumentException>(() => _secrets.Import("gemini", variable, Env("value")));

    [Fact]
    public void An_overlong_variable_name_is_rejected() =>
        Assert.Throws<ArgumentException>(() => _secrets.Import("gemini", new string('A', 129), Env("value")));

    [Fact]
    public void User_environment_wins_over_the_process_environment()
    {
        _secrets.Import("gemini", "MY_KEY", Env("user-value", "process-value"));
        Assert.Equal("user-value", _secrets.Get("gemini"));
        _secrets.Import("github", "MY_KEY", Env(null, "process-value"));
        Assert.Equal("process-value", _secrets.Get("github"));
    }

    [Theory] [InlineData(null)] [InlineData("")] [InlineData("   ")]
    public void An_unset_or_blank_variable_is_rejected(string? value) =>
        Assert.Throws<ArgumentException>(() => _secrets.Import("gemini", "MY_KEY", Env(value)));

    [Fact]
    public void A_value_over_8_kb_is_rejected_and_not_stored()
    {
        var big = new string('x', 8193);
        var e = Assert.Throws<ArgumentException>(() => _secrets.Import("gemini", "MY_KEY", Env(big)));
        Assert.False(_secrets.Has("gemini"));
        Assert.DoesNotContain(big, e.Message);
    }

    [Fact]
    public void The_value_never_appears_in_errors()
    {
        const string canary = "canary-secret-value-12345";
        var e = Assert.Throws<ArgumentException>(() => _secrets.Import("phone", "MY_KEY", Env(canary)));
        Assert.DoesNotContain(canary, e.Message);
        Assert.Equal("Unknown credential.", e.Message);
    }

    [Theory]
    [InlineData("gemini", true)] [InlineData("ai.custom", true)] [InlineData("cloud", true)]
    [InlineData("google.refresh", false)] [InlineData("phone", false)] [InlineData("gemini!", false)] [InlineData(null, false)]
    public void Set_and_import_share_one_allowlist(string? name, bool allowed) =>
        Assert.Equal(allowed, Secrets.IsUserSettable(name));
}
