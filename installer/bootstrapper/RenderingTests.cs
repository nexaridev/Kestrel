using System.Reflection;

namespace Kestrel.Setup;

internal static class RenderingTests
{
    public static object Run()
    {
        ApplicationConfiguration.Initialize();
        int checks=0;
        foreach(Control control in new Control[]{new InstallerCheckBox { Text="Desktop shortcut",Checked=true },new InstallerButton { Text="Update / repair",Accent=true }})
        using(control)
        {
            control.Size=new Size(220,42);control.BackColor=Color.FromArgb(11,16,24);
            control.CreateControl();
            var mouse=new MouseEventArgs(MouseButtons.Left,1,12,12,0);
            typeof(Control).GetMethod("OnMouseDown",BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(control,[mouse]);
            using var bitmap=new Bitmap(300,120);
            using(var graphics=Graphics.FromImage(bitmap))
            {
                graphics.Clear(Color.Magenta);
                graphics.TranslateTransform(37,29);
                graphics.SetClip(new Rectangle(0,0,220,42));
                for(int frame=0;frame<20;frame++)
                {
                    foreach(string transition in new[]{"OnMouseEnter","OnMouseLeave"})
                        control.GetType().GetMethod(transition,BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(control,[EventArgs.Empty]);
                    var paint=new PaintEventArgs(graphics,new Rectangle(0,0,220,42));
                    foreach(string method in new[]{"OnPaintBackground","OnPaint"})
                        control.GetType().GetMethod(method,BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(control,[paint]);
                }
            }
            for(int y=0;y<bitmap.Height;y++)for(int x=0;x<bitmap.Width;x++)
                if(!new Rectangle(37,29,220,42).Contains(x,y)&&bitmap.GetPixel(x,y).ToArgb()!=Color.Magenta.ToArgb())
                    throw new InvalidOperationException(control.GetType().Name+" painted outside its translated bounds while pressed.");
            checks++;
        }
        return new { ok=true,checks,framesPerControl=20,state="mouse down and repeated hover/leave, translated and clipped repaint" };
    }
}
