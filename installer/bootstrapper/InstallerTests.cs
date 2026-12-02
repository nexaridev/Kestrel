using System.IO.Compression;
using System.Text.Json;

namespace Kestrel.Setup;

public static class InstallerTests
{
    public static async Task<object> Run()
    {
        string root=Path.Combine(Path.GetTempPath(),"Kestrel-installer-tests-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
        var checks=new List<string>();
        void Check(bool condition,string label) { if(!condition)throw new Exception(label);checks.Add(label); }
        string old=@"C:\Existing;%USERPROFILE%\bin";
        string updated=InstallerEngine.AddPathEntry(old,@"C:\Users\Someone\AppData\Local\Kestrel");
        Check(updated.StartsWith(old+";"),"PATH entries preserved");
        Check(InstallerEngine.AddPathEntry(updated,@"c:\users\someone\appdata\local\kestrel\")==updated,"PATH duplicate prevented");
        Check(InstallerEngine.RemovePathEntry(updated,@"C:\Users\Someone\AppData\Local\Kestrel")==old,"PATH removal preserves others");
        Check(InstallerEngine.ParseChecksum(new string('a',64)+"  Kestrel-windows-x64.zip\n",InstallerEngine.AssetName)==new string('a',64),"checksum manifest parsed");
        string source=Path.Combine(root,"source");Directory.CreateDirectory(source);
        foreach(string name in new[]{"Kestrel.exe","kestrel-cli.exe","kestrel-mcp.exe"})File.WriteAllText(Path.Combine(source,name),"fixed inert installer fixture; not executed");
        var files=Directory.GetFiles(source).ToDictionary(file=>Path.GetFileName(file)!,InstallerEngine.HashFile);
        File.WriteAllText(Path.Combine(source,"kestrel-package.json"),JsonSerializer.Serialize(new PackageManifest("Kestrel","v-test",files!)));
        string zip=Path.Combine(root,"valid.zip");ZipFile.CreateFromDirectory(source,zip);string sha=InstallerEngine.HashFile(zip);
        var engine=new InstallerEngine(Path.Combine(root,"installation"),false);
        try { await engine.InstallPackageAsync(zip,sha,"v-test",new(false,false,false),null,CancellationToken.None);throw new Exception("license was not required"); }
        catch(InvalidOperationException) { checks.Add("license acceptance required"); }
        Check(!Directory.Exists(engine.Root),"declining license creates no installation");
        Check(InstallerLicense.Text.Contains("Copyright 2026 Nexaridev")&&!InstallerLicense.Text.Contains("[yyyy]"),"license year and owner filled");
        var state=await engine.InstallPackageAsync(zip,sha,"v-test",new(false,false,true),null,CancellationToken.None);
        Check(File.Exists(Path.Combine(engine.Root,state.Package,"Kestrel.exe")),"verified package installed");
        Check(File.ReadAllText(Path.Combine(engine.Root,"kestrel-cli.cmd")).Contains("%*"),"CLI launcher forwards arguments");
        Check(File.Exists(Path.Combine(engine.Root,"install-state.json")),"installation state recorded");
        using(var acceptance=JsonDocument.Parse(File.ReadAllText(Path.Combine(engine.Root,"license-acceptance.json")) ))
            Check(acceptance.RootElement.GetProperty("sha256").GetString()==InstallerLicense.Sha256,"accepted license digest recorded");
        try { await engine.InstallPackageAsync(zip,new string('0',64),"v-test",new(false,false,true),null,CancellationToken.None);throw new Exception("bad checksum accepted"); }
        catch(InvalidDataException) { checks.Add("bad checksum rejected before activation"); }
        string malicious=Path.Combine(root,"escape.zip");
        using(var archive=ZipFile.Open(malicious,ZipArchiveMode.Create)) { using var writer=new StreamWriter(archive.CreateEntry("../escaped.txt").Open());writer.Write("must not escape"); }
        try { await engine.InstallPackageAsync(malicious,InstallerEngine.HashFile(malicious),"v-test",new(false,false,true),null,CancellationToken.None);throw new Exception("unsafe ZIP accepted"); }
        catch(InvalidDataException) { checks.Add("ZIP traversal rejected"); }
        Check(!File.Exists(Path.Combine(root,"escaped.txt")),"no traversal output created");
        var token=new CancellationToken(true);
        try { await engine.InstallPackageAsync(zip,sha,"v-test",new(false,false,true),null,token);throw new Exception("cancellation ignored"); }
        catch(OperationCanceledException) { checks.Add("cancelled operation leaves prior installation"); }
        Check(engine.ReadState()?.Version=="v-test","prior version remains selected");
        File.WriteAllText(Path.Combine(engine.Root,state.Package,"my-notes.txt"),"user file");
        int preserved=engine.Uninstall();
        Check(File.Exists(Path.Combine(engine.Root,state.Package,"my-notes.txt")),"uninstall preserves unknown user files");
        Check(!File.Exists(Path.Combine(engine.Root,"kestrel-cli.cmd")),"managed launcher removed");
        Check(!File.Exists(Path.Combine(engine.Root,state.Package,"Kestrel.exe")),"managed package removed");
        Check(!File.Exists(Path.Combine(engine.Root,"license-acceptance.json")),"managed license receipt removed");
        // Keep the bounded fixture directory for audit; no current-user integration is touched.
        return new { ok=true,checks,fixture_directory=root,installation_integration_tested=false };
    }
}
