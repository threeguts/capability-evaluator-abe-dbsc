using Microsoft.Data.Sqlite;

namespace CapabilityEvaluator.Experiments;

/// <summary>
/// Read-only accessor for the v20 encrypted_value of a specific saved
/// credential in Chrome's Login Data database. Does not decrypt anything.
/// </summary>
internal static class LoginDataReader
{
    private static readonly byte[] V20Prefix =
        { (byte)'v', (byte)'2', (byte)'0' };

    public static byte[]? ReadV20Credential(
        string dbPath, string signonRealm, string username)
    {
        var connectionString =
            $"Data Source={dbPath};Mode=ReadOnly;Pooling=False";

        using var connection = new SqliteConnection(connectionString);
        connection.Open();

        using var command = connection.CreateCommand();
        command.CommandText =
            "SELECT password_value FROM logins " +
            "WHERE signon_realm = $realm AND username_value = $user LIMIT 1";
        command.Parameters.AddWithValue("$realm", signonRealm);
        command.Parameters.AddWithValue("$user", username);

        using var reader = command.ExecuteReader();
        if (!reader.Read() || reader.IsDBNull(0))
            return null;

        var blob = reader.GetFieldValue<byte[]>(0);

        if (blob.Length < V20Prefix.Length)
            return null;

        for (int i = 0; i < V20Prefix.Length; i++)
        {
            if (blob[i] != V20Prefix[i])
                return null;
        }

        return blob;
    }
}