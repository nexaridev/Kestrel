using System.Diagnostics;
using System.Text.Json;

namespace Kestrel.Setup;

internal static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        string? Value(string name) { int i=Array.IndexOf(args,name);return i>=0&&i+1<args.Length?args[i+1]:null; }
        try
        {
            if(Value("--wait-for") is string pid)
            { try { Process.GetProcessById(int.Parse(pid)).WaitForExit(15000); }catch(ArgumentException){} }
            if(args.Contains("--render-test"))
            {
                File.WriteAllText(Value("--report")??"render-test.json",JsonSerializer.Serialize(RenderingTests.Run()));return 0;
            }
            if(args.Contains("--self-test"))
            {
                var result=InstallerTests.Run().GetAwaiter().GetResult();
                File.WriteAllText(Value("--report")??"installer-test.json",JsonSerializer.Serialize(result));return 0;
            }
            if(args.Contains("--install"))
            {
                var state=new InstallerEngine().InstallLatestAsync(new(!args.Contains("--no-path"),!args.Contains("--no-desktop"),args.Contains("--accept-license")),null,CancellationToken.None).GetAwaiter().GetResult();
                if(Value("--report") is string report)File.WriteAllText(report,JsonSerializer.Serialize(state));return 0;
            }
            if(args.Contains("--license"))
            {
                File.WriteAllText(Value("--report")??"Kestrel-license.txt",InstallerLicense.Copyright+"\n\n"+InstallerLicense.Text);return 0;
            }
            bool uninstall=args.Contains("--uninstall");
            if(uninstall&&Environment.ProcessPath is string current&&Path.GetFullPath(current).StartsWith(InstallerEngine.DefaultRoot+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))
            {
                string copy=Path.Combine(Path.GetTempPath(),"Kestrel-uninstall-"+Guid.NewGuid().ToString("N")+".exe");File.Copy(current,copy);
                var start=new ProcessStartInfo(copy) { UseShellExecute=false };
                start.ArgumentList.Add("--uninstall");start.ArgumentList.Add("--wait-for");start.ArgumentList.Add(Environment.ProcessId.ToString());
                if(args.Contains("--quiet"))start.ArgumentList.Add("--quiet");
                if(Value("--report") is string removalReport) { start.ArgumentList.Add("--report");start.ArgumentList.Add(Path.GetFullPath(removalReport)); }
                Process.Start(start);return 0;
            }
            if(uninstall&&args.Contains("--quiet"))
            {
                int preserved=new InstallerEngine().Uninstall();
                if(Value("--report") is string report)File.WriteAllText(report,JsonSerializer.Serialize(new { ok=true,preserved }));
                return 0;
            }
            ApplicationConfiguration.Initialize();using Form form=args.Contains("--license-view")?new LicenseDialog():new InstallerForm(uninstall);
            if(Value("--screenshot") is string image)
            {
                form.Opacity=0;form.ShowInTaskbar=false;
                form.Shown+=(_,_)=>
                {
                    var timer=new System.Windows.Forms.Timer { Interval=400 };bool second=false;
                    timer.Tick+=(_,_)=>
                    {
                        timer.Stop();using var bitmap=new Bitmap(form.Width,form.Height);form.DrawToBitmap(bitmap,form.ClientRectangle);
                        string output=second?Path.Combine(Path.GetDirectoryName(image)??"",Path.GetFileNameWithoutExtension(image)+".frame2.png"):image;
                        bitmap.Save(output);
                        if(args.Contains("--animation-check")&&!second) { second=true;timer.Interval=600;timer.Start(); }
                        else { timer.Dispose();form.Close(); }
                    };timer.Start();
                };
            }
            Application.Run(form);return 0;
        }
        catch(Exception error)
        {
            if(Value("--report") is string report)File.WriteAllText(report,JsonSerializer.Serialize(new { ok=false,error=error.ToString() }));
            if(!args.Contains("--self-test")&&!args.Contains("--install")&&!args.Contains("--quiet")&&!args.Contains("--render-test"))MessageBox.Show(error.Message,"Kestrel setup failed",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }
}
