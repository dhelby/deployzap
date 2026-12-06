using System.Text;

var password = Environment.GetEnvironmentVariable("DZ_SSH_PASS", EnvironmentVariableTarget.Process);
if (password is null)
{
    return 2;
}

try
{
    var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(password + "\n");
    try
    {
        using var stdout = Console.OpenStandardOutput();
        stdout.Write(bytes, 0, bytes.Length);
        stdout.Flush();
    }
    finally
    {
        Array.Clear(bytes);
    }

    return 0;
}
catch
{
    return 1;
}
finally
{
    Environment.SetEnvironmentVariable("DZ_SSH_PASS", null, EnvironmentVariableTarget.Process);
}
