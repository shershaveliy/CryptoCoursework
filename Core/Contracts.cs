namespace CryptoCoursework7.Core;

public sealed record Credentials(string Login, string Password);
public sealed record AuthResponse(string Token, string Login, DateTimeOffset ExpiresAt);
public sealed record ApiError(string Error);
public sealed record StoredFile(Guid Id, string Name, string Path, long Size, DateTimeOffset UploadedAt);
