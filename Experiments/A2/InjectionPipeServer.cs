using System.IO.Pipes;

namespace CapabilityEvaluator.Experiments;

internal sealed class InjectionPipeServer : IDisposable
{
    public sealed record KeyResult(byte[] Key, int HResult);

    private readonly string _blobName;
    private readonly string _keyName;
    private readonly TaskCompletionSource<KeyResult?> _tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task? _acceptTask;

    public InjectionPipeServer(string blobName, string keyName)
    {
        _blobName = blobName;
        _keyName = keyName;
    }

    public void StartServers()
    {
        _acceptTask = Task.Run(async () =>
        {
            try
            {
                // Both pipes act as Servers. C++ is the Client.
                using var keyPipe = new NamedPipeServerStream(_keyName, PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                await keyPipe.WaitForConnectionAsync().ConfigureAwait(false);

                var lenBuf = new byte[4];
                await ReadExactAsync(keyPipe, lenBuf, 4).ConfigureAwait(false);
                int len = BitConverter.ToInt32(lenBuf, 0);

                var keyBuf = new byte[len];
                await ReadExactAsync(keyPipe, keyBuf, len).ConfigureAwait(false);

                _tcs.TrySetResult(new KeyResult(keyBuf, 0));
            }
            catch
            {
                _tcs.TrySetResult(null);
            }
        });
    }

    public async Task WriteBlobAsync(byte[] blob)
    {
        using var blobPipe = new NamedPipeServerStream(_blobName, PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        await blobPipe.WaitForConnectionAsync().ConfigureAwait(false);

        var lenBytes = BitConverter.GetBytes(blob.Length);
        await blobPipe.WriteAsync(lenBytes).ConfigureAwait(false);
        await blobPipe.WriteAsync(blob).ConfigureAwait(false);
        await blobPipe.FlushAsync().ConfigureAwait(false);
    }

    public KeyResult? WaitForKey(TimeSpan timeout)
    {
        if (!_tcs.Task.Wait(timeout)) return null;
        return _tcs.Task.Result;
    }

    private static async Task ReadExactAsync(Stream s, byte[] buf, int count)
    {
        int off = 0;
        while (off < count)
        {
            int n = await s.ReadAsync(buf.AsMemory(off, count - off)).ConfigureAwait(false);
            if (n == 0) throw new EndOfStreamException();
            off += n;
        }
    }

    public void Dispose()
    {
        try { _acceptTask?.Wait(1000); } catch { }
    }
}