using System.Security.Cryptography;
using System.Text;

namespace Kestrel.Setup;

internal static class InstallerLicense
{
    public const string Id="Apache-2.0";
    public const string Copyright="Copyright 2026 Nexaridev";
    public static string Text=>Read("Kestrel.LICENSE");
    public static string Notice=>Read("Kestrel.NOTICE");
    public static string Credits=>Read("Kestrel.CREDITS");
    public static string Sha256=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Text))).ToLowerInvariant();
    private static string Read(string name)
    {
        using var stream=typeof(InstallerLicense).Assembly.GetManifestResourceStream(name)??throw new InvalidDataException("The installer is missing its license text.");
        using var reader=new StreamReader(stream,Encoding.UTF8);return reader.ReadToEnd().Replace("\r\n","\n");
    }
    public static void RequireAcceptance(InstallOptions options)
    {
        if(!options.AcceptLicense)throw new InvalidOperationException("Read and accept Apache License 2.0 before installing. For unattended setup, pass --accept-license.");
    }
}
