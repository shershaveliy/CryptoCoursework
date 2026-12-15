using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using CryptoCoursework7.Core;

namespace CryptoCoursework7.Client;

public sealed class ApiException(HttpStatusCode status, string message) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
}

public sealed class StorageClient : IDisposable
{
    private readonly HttpClient http;
    public string? Login { get; private set; }

    public StorageClient(string server)
    {
        if (!Uri.TryCreate(server.TrimEnd('/') + "/", UriKind.Absolute, out Uri? address)
            || address.Scheme is not ("http" or "https") || address.UserInfo.Length != 0)
            throw new ArgumentException("Укажите адрес сервера, например http://127.0.0.1:5087.");
        http = new HttpClient { BaseAddress = address, Timeout = Timeout.InfiniteTimeSpan };
    }

    public async Task RegisterAsync(string login, string password, CancellationToken token = default)
    {
        using HttpResponseMessage response = await http.PostAsJsonAsync("api/auth/register",
            new Credentials(login, password), token);
        await CheckAsync(response, token);
    }

    public async Task LoginAsync(string login, string password, CancellationToken token = default)
    {
        using HttpResponseMessage response = await http.PostAsJsonAsync("api/auth/login",
            new Credentials(login, password), token);
        await CheckAsync(response, token);
        AuthResponse result = await response.Content.ReadFromJsonAsync<AuthResponse>(token)
            ?? throw new InvalidDataException("Сервер не вернул токен.");
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", result.Token);
        Login = result.Login;
    }

    public async Task<StoredFile[]> ListAsync(CancellationToken token = default)
    {
        using HttpResponseMessage response = await http.GetAsync("api/files", token);
        await CheckAsync(response, token);
        return await response.Content.ReadFromJsonAsync<StoredFile[]>(token)
            ?? throw new InvalidDataException("Сервер не вернул список файлов.");
    }

    public async Task<StoredFile> UploadAsync(string encryptedPath, string name, CancellationToken token = default)
    {
        await using FileStream file = FileEncryption.OpenRead(encryptedPath);
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/files?name=" + Uri.EscapeDataString(name));
        request.Content = new StreamContent(file, 65536);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        await CheckAsync(response, token);
        return await response.Content.ReadFromJsonAsync<StoredFile>(token)
            ?? throw new InvalidDataException("Сервер не вернул сведения о файле.");
    }

    public async Task DownloadAsync(Guid id, string outputPath, CancellationToken token = default)
    {
        using HttpResponseMessage response = await http.GetAsync("api/files/" + id,
            HttpCompletionOption.ResponseHeadersRead, token);
        await CheckAsync(response, token);
        bool created = false;
        try
        {
            await using FileStream output = new(outputPath, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
            created = true;
            await response.Content.CopyToAsync(output, token);
        }
        catch
        {
            if (created && File.Exists(outputPath)) File.Delete(outputPath);
            throw;
        }
    }

    public async Task DeleteAsync(Guid id, CancellationToken token = default)
    {
        using HttpResponseMessage response = await http.DeleteAsync("api/files/" + id, token);
        await CheckAsync(response, token);
    }

    public async Task LogoutAsync(CancellationToken token = default)
    {
        try
        {
            using HttpResponseMessage response = await http.PostAsync("api/auth/logout", null, token);
            await CheckAsync(response, token);
        }
        finally { ClearSession(); }
    }

    public void ClearSession()
    {
        http.DefaultRequestHeaders.Authorization = null;
        Login = null;
    }

    private static async Task CheckAsync(HttpResponseMessage response, CancellationToken token)
    {
        if (response.IsSuccessStatusCode) return;
        string message = "Ошибка сервера: " + (int)response.StatusCode;
        try
        {
            ApiError? error = await response.Content.ReadFromJsonAsync<ApiError>(token);
            if (error != null) message = error.Error;
        }
        catch (JsonException) { }
        catch (NotSupportedException) { }
        throw new ApiException(response.StatusCode, message);
    }

    public void Dispose() => http.Dispose();
}
