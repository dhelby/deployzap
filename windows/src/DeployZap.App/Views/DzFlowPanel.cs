using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Foundation;

namespace DeployZap.App.Views;

public sealed class DzFlowPanel : Panel
{
    public double HorizontalSpacing { get; set; } = 6;
    public double VerticalSpacing { get; set; } = 6;

    protected override Size MeasureOverride(Size availableSize)
    {
        var maxWidth = double.IsPositiveInfinity(availableSize.Width) ? double.MaxValue : Math.Max(0, availableSize.Width);
        double x = 0, y = 0, rowHeight = 0, width = 0;
        foreach (var child in Children)
        {
            child.Measure(new Size(maxWidth, double.PositiveInfinity));
            var desired = child.DesiredSize;
            var childWidth = Math.Min(desired.Width, maxWidth);
            if (x > 0 && x + childWidth > maxWidth)
            {
                width = Math.Max(width, Math.Max(0, x - HorizontalSpacing));
                x = 0;
                y += rowHeight + VerticalSpacing;
                rowHeight = 0;
            }
            x += childWidth + HorizontalSpacing;
            rowHeight = Math.Max(rowHeight, desired.Height);
        }
        width = Math.Max(width, Math.Max(0, x - HorizontalSpacing));
        return new Size(width, y + rowHeight);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        var maxWidth = Math.Max(0, finalSize.Width);
        double x = 0, y = 0, rowHeight = 0;
        foreach (var child in Children)
        {
            var desired = child.DesiredSize;
            if (x > 0 && x + desired.Width > maxWidth)
            {
                x = 0;
                y += rowHeight + VerticalSpacing;
                rowHeight = 0;
            }
            child.Arrange(new Rect(x, y, desired.Width, desired.Height));
            x += desired.Width + HorizontalSpacing;
            rowHeight = Math.Max(rowHeight, desired.Height);
        }
        return finalSize;
    }
}
