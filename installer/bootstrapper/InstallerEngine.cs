using System.IO.Compression;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Kestrel.Setup;

public record InstallOptions(bool AddPath=true, bool DesktopShortcut=true, bool AcceptLicense=false);
public record InstallProgress(int Percent, string Message);
public record InstalledState(string Version, string Package, string Sha256, string[] Packages, bool PathAdded, bool DesktopShortcut);
public record PackageManifest(string Product, string Version, Dictionary<string,string> Files);

public sealed class InstallerEngine
{
    public static readonly string DefaultRoot=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Kestrel");
    public const string Repository="nexaridev/Kestrel";
    public const string AssetName="Kestrel-windows-x64.zip";
    public string Root { get; }
    private readonly bool integrate;
    private static readonly JsonSerializerOptions JsonOptions=new() { PropertyNameCaseInsensitive=true, WriteIndented=true };
    private static readonly HttpClient Http=new(new HttpClientHandler { AllowAutoRedirect=true }) { Timeout=TimeSpan.FromMinutes(10) };
    static InstallerEngine() { Http.DefaultRequestHeaders.UserAgent.ParseAdd("KestrelSetup/0.2.5"); }

    public InstallerEngine(string? root=null, bool integrate=true)
    {
        Root=Path.GetFullPath(root??DefaultRoot);
        this.integrate=integrate;
        if (integrate&&!Root.Equals(Path.GetFullPath(DefaultRoot),StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Per-user integration only supports LocalAppData\\Kestrel.");
    }

    public InstalledState? ReadState()
    {
        string path=Path.Combine(Root,"install-state.json");
        return File.Exists(path)?JsonSerializer.Deserialize<InstalledState>(File.ReadAllText(path),JsonOptions):null;
    }

    public async Task<InstalledState> InstallLatestAsync(InstallOptions options, IProgress<InstallProgress>? progress, CancellationToken token)
    {
        InstallerLicense.RequireAcceptance(options);
        progress?.Report(new(2,"Finding the latest release on GitHub…"));
        string json=await GetTextAsync($"https://api.github.com/repos/{Repository}/releases/latest",512*1024,token);
        using JsonDocument document=JsonDocument.Parse(json);
        JsonElement release=document.RootElement;
        string version=release.GetProperty("tag_name").GetString()??throw new InvalidDataException("Release has no tag.");
        if (!Regex.IsMatch(version,@"^[A-Za-z0-9._-]{1,80}$"))throw new InvalidDataException("Invalid release tag.");
        var assets=release.GetProperty("assets").EnumerateArray().ToArray();
        string Url(string name)
        {
            var matches=assets.Where(a=>a.GetProperty("name").GetString()==name).ToArray();
            if(matches.Length!=1)throw new InvalidDataException($"The GitHub release needs {name}. Try again after publishing finishes.");
            string url=matches[0].GetProperty("browser_download_url").GetString()!;
            ValidateAssetUrl(url);
            return url;
        }
        string checksumText=await GetTextAsync(Url("SHA256SUMS.txt"),65536,token);
        string sha=ParseChecksum(checksumText,AssetName);
        Directory.CreateDirectory(Root);RejectReparse(Root);
        string staging=Path.Combine(Root,".staging-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(staging);
        try
        {
            string zip=Path.Combine(staging,"package.zip");
            await DownloadAsync(Url(AssetName),zip,progress,token);
            return await InstallPackageAsync(zip,sha,version,options,progress,token);
        }
        finally { DeleteStaging(staging); }
    }

    public async Task<InstalledState> InstallPackageAsync(string zip, string sha, string version, InstallOptions options, IProgress<InstallProgress>? progress, CancellationToken token)
    {
        InstallerLicense.RequireAcceptance(options);
        if (!Regex.IsMatch(version,@"^[A-Za-z0-9._-]{1,80}$")||!Regex.IsMatch(sha,@"^[a-fA-F0-9]{64}$"))
            throw new InvalidDataException("Invalid package identity.");
        progress?.Report(new(70,"Verifying the downloaded SHA-256…"));
        if (!HashFile(zip).Equals(sha,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Package checksum mismatch. Nothing was installed.");
        Directory.CreateDirectory(Root);RejectReparse(Root);
        string versions=Within(Root,Path.Combine(Root,"packages"));
        Directory.CreateDirectory(versions);RejectReparse(versions);
        string staging=Within(Root,Path.Combine(Root,".staging-"+Guid.NewGuid().ToString("N")));
        Directory.CreateDirectory(staging);
        InstalledState? previous=ReadState();
        string packageName=version+"-"+sha[..12].ToLowerInvariant();
        string destination=Within(versions,Path.Combine(versions,packageName));
        bool created=false;
        try
        {
            progress?.Report(new(76,"Extracting Kestrel, CLI and MCP…"));
            await Task.Run(()=>ExtractChecked(zip,staging,token),token);
            PackageManifest manifest=VerifyPackage(staging,version,token);
            progress?.Report(new(91,"Activating the verified release…"));
            if (Directory.Exists(destination)) VerifyPackage(destination,version,token);
            else { Directory.Move(staging,destination);created=true; }
            token.ThrowIfCancellationRequested();
            string relative=Path.GetRelativePath(Root,destination);
            var packages=(previous?.Packages??[]).Append(relative).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            bool pathAdded=previous?.PathAdded??false;
            if(integrate&&options.AddPath)
            {
                string old=Environment.GetEnvironmentVariable("Path",EnvironmentVariableTarget.User)??"";
                string updated=AddPathEntry(old,Root);
                if(updated!=old) { Environment.SetEnvironmentVariable("Path",updated,EnvironmentVariableTarget.User);pathAdded=true;BroadcastEnvironment(); }
            }
            // Keep executable names stable on PATH; previous version directories remain intact.
            AtomicText(Path.Combine(Root,"kestrel-cli.cmd"),Shim(relative,"kestrel-cli.exe"));
            AtomicText(Path.Combine(Root,"kestrel-mcp.cmd"),Shim(relative,"kestrel-mcp.exe"));
            AtomicText(Path.Combine(Root,"kestrel.cmd"),Shim(relative,"Kestrel.exe"));
            bool networkReady=File.Exists(Path.Combine(destination,"tools","network","python","python.exe"))
                &&File.Exists(Path.Combine(destination,"tools","network","dbhound","dbhound2.py"));
            AtomicText(Path.Combine(Root,"network-tools.json"),JsonSerializer.Serialize(new { installed=networkReady, directory=Path.Combine(destination,"tools","network"), nmap="Optional official installer", version },JsonOptions));
            var state=new InstalledState(version,relative,sha,packages,pathAdded,options.DesktopShortcut);
            if(integrate)
            {
                if(options.DesktopShortcut)CreateShortcut(DesktopLink(),Path.Combine(destination,"Kestrel.exe"));
                string start=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs),"Kestrel");
                Directory.CreateDirectory(start);CreateShortcut(Path.Combine(start,"Kestrel.lnk"),Path.Combine(destination,"Kestrel.exe"));
                string? setup=Environment.ProcessPath;
                string installedSetup=Path.Combine(Root,"KestrelSetup.exe");
                if(setup!=null&&!Path.GetFullPath(setup).Equals(installedSetup,StringComparison.OrdinalIgnoreCase))
                    File.Copy(setup,installedSetup,true);
                using RegistryKey key=Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\Kestrel");
                key.SetValue("DisplayName","Kestrel Recovery Workbench");key.SetValue("DisplayVersion",version);
                key.SetValue("Publisher","Nexaridev");key.SetValue("InstallLocation",Root);
                key.SetValue("DisplayIcon",Path.Combine(destination,"Kestrel.exe"));
                key.SetValue("UninstallString",'"'+installedSetup+"\" --uninstall");
                key.SetValue("NoModify",1);key.SetValue("NoRepair",1);
            }
            AtomicText(Path.Combine(Root,"license-acceptance.json"),JsonSerializer.Serialize(new { license=InstallerLicense.Id,sha256=InstallerLicense.Sha256,copyright=InstallerLicense.Copyright,accepted_at=DateTimeOffset.UtcNow,version },JsonOptions));
            AtomicText(Path.Combine(Root,"install-state.json"),JsonSerializer.Serialize(state,JsonOptions));
            progress?.Report(new(100,"Installed. Network Hound tools are included. Nmap uses its official installer."));
            return state;
        }
        catch
        {
            // Before integration the previous package and shims are untouched.
            // Keep a newly extracted package on integration failure for repair; never delete user files.
            if(created)progress?.Report(new(90,"Verified package retained for repair; installation did not finish."));
            throw;
        }
        finally { DeleteStaging(staging); }
    }

    public int Uninstall()
    {
        RejectReparse(Root);
        InstalledState state=ReadState()??throw new InvalidOperationException("No Kestrel installation record was found.");
        int preserved=0;
        foreach(string relative in state.Packages)
        {
            string package=Within(Path.Combine(Root,"packages"),Path.Combine(Root,relative));
            if(!Directory.Exists(package))continue;
            RejectReparse(package);
            string manifestPath=Path.Combine(package,"kestrel-package.json");
            if(!File.Exists(manifestPath)) { preserved++;continue; }
            var manifest=JsonSerializer.Deserialize<PackageManifest>(File.ReadAllText(manifestPath),JsonOptions)!;
            foreach(var pair in manifest.Files)
            {
                string file=SafeEntry(package,pair.Key);
                if(File.Exists(file)&&HashFile(file).Equals(pair.Value,StringComparison.OrdinalIgnoreCase))File.Delete(file);
                else if(File.Exists(file))preserved++;
            }
            File.Delete(manifestPath);RemoveEmptyDirectories(package);
        }
        foreach(string name in new[]{"kestrel-cli.cmd","kestrel-mcp.cmd","kestrel.cmd"})
        {
            string file=Path.Combine(Root,name);
            if(File.Exists(file)&&File.ReadAllText(file).StartsWith("@rem Kestrel managed launcher",StringComparison.Ordinal))File.Delete(file);
        }
        if(integrate)
        {
            if(state.PathAdded)
            {
                string old=Environment.GetEnvironmentVariable("Path",EnvironmentVariableTarget.User)??"";
                Environment.SetEnvironmentVariable("Path",RemovePathEntry(old,Root),EnvironmentVariableTarget.User);BroadcastEnvironment();
            }
            DeleteOwnedShortcut(DesktopLink());
            string start=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs),"Kestrel");
            DeleteOwnedShortcut(Path.Combine(start,"Kestrel.lnk"));
            if(Directory.Exists(start)&&!Directory.EnumerateFileSystemEntries(start).Any())Directory.Delete(start);
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\Kestrel",false);
            string setup=Path.Combine(Root,"KestrelSetup.exe");
            if(File.Exists(setup)&&!string.Equals(Environment.ProcessPath,setup,StringComparison.OrdinalIgnoreCase))File.Delete(setup);
        }
        File.Delete(Path.Combine(Root,"install-state.json"));File.Delete(Path.Combine(Root,"license-acceptance.json"));RemoveEmptyDirectories(Root);
        return preserved;
    }

    public static string ParseChecksum(string text,string file)
    {
        var matches=text.Split('\n').Select(line=>line.Trim().Split([' ','\t'],StringSplitOptions.RemoveEmptyEntries))
            .Where(parts=>parts.Length==2&&parts[1].TrimStart('*')==file&&Regex.IsMatch(parts[0],@"^[a-fA-F0-9]{64}$")).ToArray();
        return matches.Length==1?matches[0][0].ToLowerInvariant():throw new InvalidDataException("The checksum manifest has no unique package checksum.");
    }

    public static string AddPathEntry(string current,string entry)
    {
        if(current.Split(';').Any(p=>SamePath(p,entry)))return current;
        return current+(current.Length>0&&!current.EndsWith(';')?";":"")+entry;
    }
    public static string RemovePathEntry(string current,string entry)=>string.Join(';',current.Split(';').Where(p=>!SamePath(p,entry)));
    private static bool SamePath(string left,string right)
    {
        try { return Path.GetFullPath(Environment.ExpandEnvironmentVariables(left.Trim().Trim('"'))).TrimEnd('\\','/').Equals(Path.GetFullPath(right).TrimEnd('\\','/'),StringComparison.OrdinalIgnoreCase); }
        catch { return false; }
    }
    private static string Shim(string relative,string exe)=>"@rem Kestrel managed launcher\r\n@echo off\r\n\"%~dp0"+relative.Replace('/','\\')+"\\"+exe+"\" %*\r\n";
    public static string HashFile(string path) { using var stream=File.OpenRead(path);return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant(); }
    private static void ValidateAssetUrl(string url)
    {
        var uri=new Uri(url);
        if(uri.Scheme!="https"||uri.Host!="github.com"||!uri.AbsolutePath.StartsWith('/'+Repository+"/releases/download/",StringComparison.Ordinal))
            throw new InvalidDataException("Release asset is not hosted by the configured GitHub repository.");
    }
    private static async Task<string> GetTextAsync(string url,int limit,CancellationToken token)
    {
        using var response=await Http.GetAsync(url,HttpCompletionOption.ResponseHeadersRead,token);response.EnsureSuccessStatusCode();
        using var source=await response.Content.ReadAsStreamAsync(token);using var bytes=new MemoryStream();
        byte[] buffer=new byte[16384];int n;
        while((n=await source.ReadAsync(buffer,token))>0) { if(bytes.Length+n>limit)throw new InvalidDataException("Release response exceeds its read limit.");bytes.Write(buffer,0,n); }
        return System.Text.Encoding.UTF8.GetString(bytes.ToArray());
    }
    private static async Task DownloadAsync(string url,string path,IProgress<InstallProgress>? progress,CancellationToken token)
    {
        using var response=await Http.GetAsync(url,HttpCompletionOption.ResponseHeadersRead,token);response.EnsureSuccessStatusCode();
        using var source=await response.Content.ReadAsStreamAsync(token);using var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write);
        long total=response.Content.Headers.ContentLength??0;byte[] buffer=new byte[1<<20];int n;long count=0;
        while((n=await source.ReadAsync(buffer,token))>0)
        {
            count+=n;if(count>512L<<20)throw new InvalidDataException("Release download exceeds 512 MiB.");
            await output.WriteAsync(buffer.AsMemory(0,n),token);
            progress?.Report(new(total>0?Math.Min(68,5+(int)(63*count/total)):10,$"Downloading Kestrel… {count/(1024*1024)} MiB"));
        }
    }
    private static void ExtractChecked(string zip,string root,CancellationToken token)
    {
        using var archive=ZipFile.OpenRead(zip);long total=0;var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if(archive.Entries.Count>30000)throw new InvalidDataException("Package has too many entries.");
        foreach(var entry in archive.Entries)
        {
            token.ThrowIfCancellationRequested();string file=SafeEntry(root,entry.FullName);
            if(!names.Add(file))throw new InvalidDataException("Duplicate package entry.");
            if(((entry.ExternalAttributes>>16)&0xF000)==0xA000)throw new InvalidDataException("Package symlinks are not allowed.");
            total+=entry.Length;if(total>2L<<30)throw new InvalidDataException("Expanded package exceeds 2 GiB.");
            if(entry.FullName.EndsWith('/')||entry.FullName.EndsWith('\\')) { Directory.CreateDirectory(file);continue; }
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            using var input=entry.Open();using var output=new FileStream(file,FileMode.CreateNew,FileAccess.Write);input.CopyTo(output);
        }
    }
    private static PackageManifest VerifyPackage(string root,string version,CancellationToken token)
    {
        RejectReparse(root);
        string metadata=Path.Combine(root,"kestrel-package.json");
        if(!File.Exists(metadata)||new FileInfo(metadata).Length>16<<20)throw new InvalidDataException("Missing or oversized package manifest.");
        var manifest=JsonSerializer.Deserialize<PackageManifest>(File.ReadAllText(metadata),JsonOptions)??throw new InvalidDataException("Invalid package manifest.");
        if(manifest.Product!="Kestrel"||manifest.Version!=version||manifest.Files.Count>30000)throw new InvalidDataException("Package identity does not match the release.");
        foreach(string required in new[]{"Kestrel.exe","kestrel-cli.exe","kestrel-mcp.exe"})
            if(!manifest.Files.ContainsKey(required))throw new InvalidDataException("Package is missing "+required);
        foreach(var pair in manifest.Files)
        {
            token.ThrowIfCancellationRequested();string file=SafeEntry(root,pair.Key);
            if(!File.Exists(file)||!HashFile(file).Equals(pair.Value,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Package file checksum differs: "+pair.Key);
        }
        var expected=manifest.Files.Keys.Select(name=>SafeEntry(root,name)).Append(metadata).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if(Directory.EnumerateFiles(root,"*",SearchOption.AllDirectories).Any(file=>!expected.Contains(file)))
            throw new InvalidDataException("Package contains files outside its manifest.");
        return manifest;
    }
    private static string SafeEntry(string root,string relative)
    {
        string normalized=relative.Replace('\\','/').TrimEnd('/');
        if(normalized.Length==0||Path.IsPathRooted(normalized)||normalized.Contains(':'))throw new InvalidDataException("Unsafe archive path.");
        foreach(string segment in normalized.Split('/'))
            if(segment is "" or "." or ".."||segment.EndsWith(' ')||segment.EndsWith('.')||segment.IndexOfAny(Path.GetInvalidFileNameChars())>=0||Regex.IsMatch(segment,@"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)",RegexOptions.IgnoreCase))
                throw new InvalidDataException("Unsafe archive filename.");
        string target=Within(root,Path.Combine(root,normalized.Replace('/',Path.DirectorySeparatorChar)));
        string? parent=Path.GetDirectoryName(target);
        while(parent!=null&&parent.StartsWith(Path.GetFullPath(root),StringComparison.OrdinalIgnoreCase)) { if(Directory.Exists(parent))RejectReparse(parent);parent=Path.GetDirectoryName(parent); }
        if(File.Exists(target)&&File.GetAttributes(target).HasFlag(FileAttributes.ReparsePoint))throw new InvalidDataException("Reparse-point files are not supported.");
        return target;
    }
    private static string Within(string root,string target)
    {
        root=Path.GetFullPath(root).TrimEnd('\\','/');target=Path.GetFullPath(target);
        if(!target.StartsWith(root+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Path escapes the installation directory.");
        return target;
    }
    private static void RejectReparse(string path) { if(File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))throw new InvalidDataException("Installation directories cannot be links or reparse points."); }
    private void DeleteStaging(string staging)
    {
        string target=Within(Root,staging);
        if(!Path.GetFileName(target).StartsWith(".staging-",StringComparison.Ordinal)||!Directory.Exists(target))return;
        RejectReparse(target);Directory.Delete(target,true);
    }
    private static void RemoveEmptyDirectories(string root)
    {
        if(!Directory.Exists(root))return;RejectReparse(root);
        foreach(string child in Directory.EnumerateDirectories(root))RemoveEmptyDirectories(child);
        if(!Directory.EnumerateFileSystemEntries(root).Any())Directory.Delete(root);
    }
    private static void AtomicText(string target,string text)
    {
        string temporary=target+"."+Guid.NewGuid().ToString("N")+".tmp";
        File.WriteAllText(temporary,text,new System.Text.UTF8Encoding(false));File.Move(temporary,target,true);
    }
    private static string DesktopLink()=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"Kestrel.lnk");
    private static void CreateShortcut(string path,string target)
    {
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
        dynamic shortcut=shell.CreateShortcut(path);shortcut.TargetPath=target;shortcut.WorkingDirectory=Path.GetDirectoryName(target);
        shortcut.IconLocation=target+",0";shortcut.Description="Kestrel Recovery Workbench";shortcut.Save();
        Marshal.FinalReleaseComObject(shortcut);Marshal.FinalReleaseComObject(shell);
    }
    private void DeleteOwnedShortcut(string path)
    {
        if(!File.Exists(path))return;
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;dynamic shortcut=shell.CreateShortcut(path);
        string target=shortcut.TargetPath;Marshal.FinalReleaseComObject(shortcut);Marshal.FinalReleaseComObject(shell);
        if(Path.GetFullPath(target).StartsWith(Root+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))File.Delete(path);
    }
    [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern IntPtr SendMessageTimeout(IntPtr window,uint message,UIntPtr wParam,string lParam,uint flags,uint timeout,out UIntPtr result);
    private static void BroadcastEnvironment()=>SendMessageTimeout(new IntPtr(0xffff),0x1a,UIntPtr.Zero,"Environment",2,5000,out _);
}
