using System.Net.WebSockets;
using System.Text;
using System.Text.Json;

namespace CapabilityEvaluator.Experiments;

/// <summary>
/// Minimal Chrome DevTools Protocol client: connect to a page target's
/// WebSocket, send method calls, receive results.
/// </summary>
internal sealed class CdpClient : IAsyncDisposable
{
    private readonly ClientWebSocket _ws = new();
    private readonly Dictionary<int, TaskCompletionSource<JsonElement>> _pending = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private int _nextId;

    public async Task ConnectAsync(Uri wsUri, CancellationToken ct)
    {
        await _ws.ConnectAsync(wsUri, ct);
        _ = Task.Run(() => ReceiveLoopAsync(_cts.Token), _cts.Token);
    }

    public async Task<JsonElement> SendAsync(
        string method, object? @params, CancellationToken ct)
    {
        int id = Interlocked.Increment(ref _nextId);
        var tcs = new TaskCompletionSource<JsonElement>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;

        var message = new Dictionary<string, object?>
        {
            ["id"] = id,
            ["method"] = method
        };
        if (@params is not null) message["params"] = @params;

        await _sendLock.WaitAsync(ct);
        try
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(message);
            await _ws.SendAsync(
                new ArraySegment<byte>(bytes),
                WebSocketMessageType.Text, true, ct);
        }
        finally
        {
            _sendLock.Release();
        }

        return await tcs.Task.WaitAsync(ct);
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        var buffer = new byte[64 * 1024];
        try
        {
            while (_ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
            {
                var sb = new StringBuilder();
                WebSocketReceiveResult r;
                do
                {
                    r = await _ws.ReceiveAsync(
                        new ArraySegment<byte>(buffer), ct);
                    if (r.MessageType == WebSocketMessageType.Close) return;
                    sb.Append(Encoding.UTF8.GetString(buffer, 0, r.Count));
                } while (!r.EndOfMessage);

                using var doc = JsonDocument.Parse(sb.ToString());
                var root = doc.RootElement;
                if (!root.TryGetProperty("id", out var idProp)) continue;

                int id = idProp.GetInt32();
                if (!_pending.TryGetValue(id, out var tcs)) continue;
                _pending.Remove(id);

                if (root.TryGetProperty("error", out var err))
                    tcs.TrySetException(new InvalidOperationException(err.ToString()));
                else if (root.TryGetProperty("result", out var result))
                    tcs.TrySetResult(result.Clone());
            }
        }
        catch
        {
            foreach (var kv in _pending) kv.Value.TrySetCanceled();
            _pending.Clear();
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try
        {
            if (_ws.State == WebSocketState.Open)
                await _ws.CloseAsync(
                    WebSocketCloseStatus.NormalClosure, "done",
                    CancellationToken.None);
        }
        catch { }
        _ws.Dispose();
        _cts.Dispose();
    }
}