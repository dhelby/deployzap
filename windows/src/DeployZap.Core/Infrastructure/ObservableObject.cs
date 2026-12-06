using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace DeployZap.Core.Infrastructure;

public abstract class ObservableObject : INotifyPropertyChanged
{
    private PropertyChangedEventHandler? _propertyChanged;

    public event PropertyChangedEventHandler? PropertyChanged
    {
        add => _propertyChanged += value;
        remove => _propertyChanged -= value;
    }

    protected bool SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        _propertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));

    protected void NotifyStateChanged() => OnPropertyChanged(string.Empty);

    protected void ClearPropertyChangedHandlers() => _propertyChanged = null;
}
