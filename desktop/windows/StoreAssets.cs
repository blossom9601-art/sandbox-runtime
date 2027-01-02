// Build-time conversion only. Never shipped or used to create a new mark.
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;

internal static class StoreAssets {
    private static void Main(string[] args) {
        if (args.Length < 3) throw new ArgumentException("Expected input, output and sizes");
        using (var source = new Bitmap(args[0])) {
            if (source.RawFormat.Guid != ImageFormat.Png.Guid ||
                !Image.IsAlphaPixelFormat(source.PixelFormat) ||
                source.Width != source.Height || source.Width != 256)
                throw new InvalidDataException("Expected the reviewed square RGBA logo");
            for (int i = 2; i < args.Length; ++i) {
                int n = int.Parse(args[i], NumberStyles.None, CultureInfo.InvariantCulture);
                if (n < 16 || n > 600) throw new ArgumentOutOfRangeException("size");
                string path = Path.Combine(args[1], n.ToString(CultureInfo.InvariantCulture) + ".png");
                using (var bitmap = new Bitmap(n, n, PixelFormat.Format32bppArgb)) {
                    using (var g = Graphics.FromImage(bitmap))
                    using (var attrs = new ImageAttributes()) {
                        g.Clear(Color.Transparent);
                        g.CompositingMode = CompositingMode.SourceCopy;
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        attrs.SetWrapMode(WrapMode.TileFlipXY);
                        g.DrawImage(source, new Rectangle(0, 0, n, n), 0, 0,
                                    source.Width, source.Height, GraphicsUnit.Pixel, attrs);
                    }
                    // The branding must remain visible on a transparent surface.
                    bool edge = false, solid = false;
                    for (int y = 0; y < n; ++y) {
                        for (int x = 0; x < n; ++x) {
                            byte a = bitmap.GetPixel(x, y).A;
                            if (a == 0 && (x == 0 || y == 0 || x == n-1 || y == n-1)) edge = true;
                            if (a >= 200) solid = true;
                        }
                    }
                    if (!solid || !edge) throw new InvalidDataException("Invalid icon opacity");
                    using (var f = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
                        bitmap.Save(f, ImageFormat.Png);
                }
            }
        }
    }
}
