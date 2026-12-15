using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using CryptoCoursework7.Core;
using Microsoft.AspNetCore.Identity;

namespace CryptoCoursework7.Server;

public sealed record User(Guid Id, string Login, string PasswordHash);
public sealed record Session(Guid UserId, string Login, DateTimeOffset ExpiresAt);

public sealed class HttpProblem(int status, string message) : Exception(message)
{
    public int Status { get; } = status;
}

public sealed class UserStore
{
    private readonly string path;
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly PasswordHasher<User> hasher = new();
    private readonly ConcurrentDictionary<string, Session> sessions = new();
    private List<User> users;

    public UserStore(string directory)
    {
        Directory.CreateDirectory(directory);
        path = Path.Combine(directory, "users.json");
        users = File.Exists(path)
            ? JsonSerializer.Deserialize<List<User>>(File.ReadAllText(path))
                ?? throw new InvalidDataException("Повреждён список пользователей.")
            : [];
        if (users.Select(x => x.Login).Distinct(StringComparer.OrdinalIgnoreCase).Count() != users.Count)
            throw new InvalidDataException("В списке пользователей повторяются логины.");
    }

    public async Task RegisterAsync(Credentials credentials, CancellationToken token)
    {
        string login = Validate(credentials);
        await gate.WaitAsync(token);
        try
        {
            if (users.Any(x => string.Equals(x.Login, login, StringComparison.OrdinalIgnoreCase)))
                throw new HttpProblem(409, "Этот логин уже занят.");
            var user = new User(Guid.NewGuid(), login, "");
            user = user with { PasswordHash = hasher.HashPassword(user, credentials.Password) };
            var updated = new List<User>(users) { user };
            string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(updated), token);
                File.Move(temporary, path, true);
                users = updated;
            }
            finally
            {
                if (File.Exists(temporary)) File.Delete(temporary);
            }
        }
        finally { gate.Release(); }
    }

    public async Task<AuthResponse> LoginAsync(Credentials credentials, CancellationToken token)
    {
        string login = Validate(credentials);
        User? user;
        await gate.WaitAsync(token);
        try { user = users.Find(x => string.Equals(x.Login, login, StringComparison.OrdinalIgnoreCase)); }
        finally { gate.Release(); }
        if (user == null || hasher.VerifyHashedPassword(user, user.PasswordHash, credentials.Password)
            == PasswordVerificationResult.Failed)
            throw new HttpProblem(401, "Неверный логин или пароль.");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var pair in sessions)
            if (pair.Value.ExpiresAt <= now) sessions.TryRemove(pair.Key, out _);
        string tokenValue = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var session = new Session(user.Id, user.Login, now.AddHours(8));
        sessions[Fingerprint(tokenValue)] = session;
        return new AuthResponse(tokenValue, user.Login, session.ExpiresAt);
    }

    public Session Authorize(string authorization)
    {
        if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            throw new HttpProblem(401, "Требуется авторизация.");
        string value = authorization[7..];
        if (value.Length != 64) throw new HttpProblem(401, "Недействительный токен.");
        string hash = Fingerprint(value);
        if (!sessions.TryGetValue(hash, out Session? session))
            throw new HttpProblem(401, "Недействительный токен. Войдите снова.");
        if (session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            sessions.TryRemove(hash, out _);
            throw new HttpProblem(401, "Срок действия токена истёк. Войдите снова.");
        }
        return session;
    }

    public void Logout(string authorization) => sessions.TryRemove(Fingerprint(authorization[7..]), out _);

    private static string Fingerprint(string token) => Convert.ToHexString(
        SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token)));

    private static string Validate(Credentials credentials)
    {
        string login = credentials.Login?.Trim() ?? "";
        if (!Regex.IsMatch(login, @"\A[\p{L}\p{N}_.-]{3,32}\z"))
            throw new HttpProblem(400, "Логин: 3–32 буквы, цифры, точки, дефисы или подчёркивания.");
        if (credentials.Password == null || credentials.Password.Length < 8 || credentials.Password.Length > 128)
            throw new HttpProblem(400, "Пароль должен содержать от 8 до 128 символов.");
        return login;
    }
}
