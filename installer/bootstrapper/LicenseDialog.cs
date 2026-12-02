using System.Runtime.InteropServices;

namespace Kestrel.Setup;

internal sealed class LicenseDialog : Form
{
    [DllImport("user32.dll")] private static extern bool ReleaseCapture();
    [DllImport("user32.dll")] private static extern nint SendMessage(nint handle,uint message,nint wparam,nint lparam);
    public LicenseDialog()
    {
        Text="Apache License 2.0";FormBorderStyle=FormBorderStyle.None;ControlBox=false;MaximizeBox=false;MinimizeBox=false;
        ClientSize=new Size(820,650);StartPosition=FormStartPosition.CenterParent;
        BackColor=Color.FromArgb(10,17,26);ForeColor=Color.FromArgb(220,233,241);Font=new Font("Segoe UI",10);
        var canvas=new InstallerCanvas { Dock=DockStyle.Fill,Padding=new Padding(1) };Controls.Add(canvas);
        var title=new Panel { Dock=DockStyle.Top,Height=42,BackColor=Color.Transparent };
        var caption=new Label { Text="Apache License 2.0",Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft,Padding=new Padding(18,0,0,0),BackColor=Color.Transparent };
        title.Controls.Add(caption);
        foreach(var text in new[]{"−","×"})
        {
            bool close=text=="×";
            var button=new Button { Text=text,Dock=DockStyle.Right,Width=46,FlatStyle=FlatStyle.Flat,BackColor=Color.FromArgb(14,24,36),ForeColor=ForeColor,TabStop=false,AccessibleName=close?"Close license":"Minimize license" };
            button.FlatAppearance.BorderSize=0;
            button.Click+=(_,_)=>{ if(close)Close();else WindowState=FormWindowState.Minimized; };title.Controls.Add(button);
        }
        MouseEventHandler drag=(_,e)=>{ if(e.Button==MouseButtons.Left) { ReleaseCapture();SendMessage(Handle,0xA1,2,0); } };
        title.MouseDown+=drag;caption.MouseDown+=drag;
        var body=new TableLayoutPanel { Dock=DockStyle.Fill,Padding=new Padding(24,8,24,22),ColumnCount=1,RowCount=3,BackColor=Color.Transparent };
        body.RowStyles.Add(new RowStyle(SizeType.Absolute,42));body.RowStyles.Add(new RowStyle(SizeType.Percent,100));body.RowStyles.Add(new RowStyle(SizeType.Absolute,58));
        var tabs=new FlowLayoutPanel { Dock=DockStyle.Fill,BackColor=Color.Transparent };
        var terms=new InstallerButton { Text="License",Width=110,Height=32 };
        var credits=new InstallerButton { Text="Credits",Width=110,Height=32 };
        tabs.Controls.Add(terms);tabs.Controls.Add(credits);body.Controls.Add(tabs);
        var textBox=new RichTextBox { Text=InstallerLicense.Copyright+"\n\n"+InstallerLicense.Text,ReadOnly=true,Dock=DockStyle.Fill,BorderStyle=BorderStyle.None,BackColor=Color.FromArgb(16,27,39),ForeColor=Color.FromArgb(202,220,232),Font=new Font("Consolas",9),DetectUrls=false };
        terms.Click+=(_,_)=>textBox.Text=InstallerLicense.Copyright+"\n\n"+InstallerLicense.Text;
        credits.Click+=(_,_)=>textBox.Text=InstallerLicense.Notice+"\n\n"+InstallerLicense.Credits;
        body.Controls.Add(textBox);
        var footer=new FlowLayoutPanel { Dock=DockStyle.Fill,FlowDirection=FlowDirection.RightToLeft,BackColor=Color.Transparent };
        var accept=new InstallerButton { Text="I accept",Accent=true,Width=140,Height=40,Margin=new Padding(8,12,0,0) };
        var decline=new InstallerButton { Text="Cancel",Width=110,Height=40,Margin=new Padding(8,12,0,0) };
        accept.Click+=(_,_)=>{DialogResult=DialogResult.OK;Close();};decline.Click+=(_,_)=>Close();
        footer.Controls.Add(accept);footer.Controls.Add(decline);body.Controls.Add(footer);
        canvas.Controls.Add(body);canvas.Controls.Add(title);
        using var path=Shapes.Rounded(new RectangleF(0,0,Width,Height),14);Region=new Region(path);
        AcceptButton=accept;CancelButton=decline;
    }
}
