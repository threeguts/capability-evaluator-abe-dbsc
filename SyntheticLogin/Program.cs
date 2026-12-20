var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

const string loginPage = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>ABE Synthetic Test</title>
</head>
<body>
    <h1>ABE Synthetic Credential Test</h1>

    <form method="post" action="/login">
        <label>
            Username:
            <input
                type="text"
                name="username"
                autocomplete="username"
                required />
        </label>

        <br><br>

        <label>
            Password:
            <input
                type="password"
                name="password"
                autocomplete="current-password"
                required />
        </label>

        <br><br>

        <button type="submit">Log in</button>
    </form>
</body>
</html>
""";

app.MapGet("/", () =>
    Results.Content(loginPage, "text/html"));

app.MapPost("/login", async (HttpRequest request) =>
{
    var form = await request.ReadFormAsync();

    // Read the submitted values, but do not store or log them.
    var username = form["username"].ToString();
    var password = form["password"].ToString();

    if (string.IsNullOrWhiteSpace(username) ||
        string.IsNullOrWhiteSpace(password))
    {
        return Results.BadRequest("Both fields are required.");
    }

    return Results.Content("""
        <!DOCTYPE html>
        <html>
        <body>
            <h1>Login successful!</h1>
            <p>This was a local synthetic test.</p>
            <p>No credentials were stored by the server.</p>
        </body>
        </html>
        """, "text/html");
});

app.Run();
