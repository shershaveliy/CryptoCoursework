using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using CryptoCoursework7.Client;
using CryptoCoursework7.Core;
using CryptoCoursework7.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using CipherMode = CryptoCoursework7.Core.CipherMode;
using PaddingMode = CryptoCoursework7.Core.PaddingMode;

namespace CryptoCoursework7.Tests;

public static class Program
{
    private static int checks;
    private static readonly Random Random = new(7004);
    private static readonly byte[] IV = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");

    public static async Task<int> Main()
    {
        string directory = Path.Combine(Path.GetTempPath(), "Coursework7Tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            TestVectors();
            Console.WriteLine("OK: контрольные блоки Camellia и Serpent, все размеры ключей.");
            await TestModesAsync();
            Console.WriteLine("OK: все режимы, набивки, пустые массивы и настоящие нули.");
            await TestFilesAsync(directory);
            Console.WriteLine("OK: потоковые файлы, границы буфера, HMAC, неверные ключи и повреждения.");
            await TestServerAsync(directory);
            Console.WriteLine("OK: HTTP API, два пользователя, изоляция файлов, параллельные запросы и перезапуск.");
            Console.WriteLine("Пройдено проверок: " + checks);
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }
        finally { Directory.Delete(directory, true); }
    }

    private static void TestVectors()
    {
        var vectors = JsonSerializer.Deserialize<Vector[]>(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Vectors.json")))!;
        foreach (Vector vector in vectors)
        {
            ISymmetricCipher cipher = CipherFactory.Create(Enum.Parse<CipherAlgorithm>(vector.Algorithm));
            cipher.SetKey(Convert.FromHexString(vector.Key));
            byte[] plaintext = Convert.FromHexString(vector.Plaintext);
            byte[] ciphertext = Convert.FromHexString(vector.Ciphertext);
            Equal(ciphertext, cipher.Encrypt(plaintext), vector.Algorithm + " independent encryption vector");
            Equal(plaintext, cipher.Decrypt(ciphertext), vector.Algorithm + " independent decryption vector");
        }
        string plaintextHex = "0123456789ABCDEFFEDCBA9876543210";
        string[] keys = [plaintextHex, plaintextHex + "0011223344556677", plaintextHex + "00112233445566778899AABBCCDDEEFF"];
        string[] expected = ["67673138549669730857065648EABE43", "B4993401B3E996F84EE5CEE7D79B09B9", "9ACC237DFF16D76C20EF7C919E3A7509"];
        for (int i = 0; i < keys.Length; i++)
        {
            var cipher = new Camellia();
            cipher.SetKey(Convert.FromHexString(keys[i]));
            Equal(Convert.FromHexString(expected[i]), cipher.Encrypt(Convert.FromHexString(plaintextHex)), "Camellia specification vector");
        }
        foreach (CipherAlgorithm algorithm in Enum.GetValues<CipherAlgorithm>())
        {
            ISymmetricCipher cipher = CipherFactory.Create(algorithm);
            Throws<InvalidOperationException>(() => cipher.Encrypt(new byte[16]));
            Throws<ArgumentException>(() => cipher.SetKey(new byte[4]));
            Throws<ArgumentNullException>(() => cipher.SetKey(null!));
            cipher.SetKey(new byte[16]);
            Throws<ArgumentException>(() => cipher.Encrypt(new byte[17]));
            Throws<ArgumentException>(() => cipher.Decrypt(new byte[15]));
        }
    }

    private static async Task TestModesAsync()
    {
        var vectors = JsonSerializer.Deserialize<ModeVector[]>(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "ModeVectors.json")))!;
        foreach (ModeVector vector in vectors)
        {
            var context = new SymmetricCipherContext(CipherFactory.Create(Enum.Parse<CipherAlgorithm>(vector.Algorithm)),
                Convert.FromHexString(vector.Key), Enum.Parse<CipherMode>(vector.Mode), PaddingMode.PKCS7,
                Convert.FromHexString(vector.IV));
            byte[] data = Convert.FromHexString(vector.Plaintext);
            byte[] expected = Convert.FromHexString(vector.Ciphertext);
            Equal(expected, await context.EncryptAsync(data), "Independent mode encryption vector");
            Equal(data, await context.DecryptAsync(expected, data.Length), "Independent mode decryption vector");
        }
        foreach (CipherAlgorithm algorithm in Enum.GetValues<CipherAlgorithm>())
        foreach (int keyLength in new[] { 16, 24, 32 })
        foreach (CipherMode mode in Enum.GetValues<CipherMode>())
        foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
        {
            byte[] key = Bytes(keyLength);
            var context = Context(algorithm, key, mode, padding);
            foreach (int length in new[] { 0, 1, 15, 16, 17, 100, 1031 })
            {
                byte[] data = Bytes(length);
                if (length > 1) data[^1] = 0;
                byte[] encrypted = await context.EncryptAsync(data);
                Check(encrypted.LongLength == context.GetEncryptedLength(length), "Ciphertext length");
                Equal(data, await context.DecryptAsync(encrypted, data.Length), "Mode round trip");
            }
        }
        var ctr = Context(CipherAlgorithm.Camellia, Bytes(16), CipherMode.CTR, PaddingMode.Zeros);
        byte[] first = Bytes(800);
        byte[] second = Bytes(800);
        byte[][] parallel = await Task.WhenAll(ctr.EncryptAsync(first), ctr.EncryptAsync(second));
        Equal(first, await ctr.DecryptAsync(parallel[0], first.Length), "Independent concurrent operation state");
        Equal(second, await ctr.DecryptAsync(parallel[1], second.Length), "Independent concurrent operation state");
        await ThrowsAsync<ArgumentException>(() => ctr.DecryptAsync(new byte[15], 1));
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await ThrowsAsync<OperationCanceledException>(() => ctr.EncryptAsync(first, cancelled.Token));
    }

    private static async Task TestFilesAsync(string directory)
    {
        string source = Path.Combine(directory, "source.bin");
        string encrypted = Path.Combine(directory, "encrypted.c7f");
        string restored = Path.Combine(directory, "restored.bin");
        foreach (CipherAlgorithm algorithm in Enum.GetValues<CipherAlgorithm>())
        foreach (CipherMode mode in Enum.GetValues<CipherMode>())
        foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
        {
            byte[] key = Bytes(32);
            int length = 65536 + (mode == CipherMode.ECB ? 0 : 17);
            byte[] data = Bytes(length);
            Array.Clear(data, data.Length - 7, 7);
            await File.WriteAllBytesAsync(source, data);
            await FileEncryption.EncryptAsync(source, encrypted, key, new(algorithm, mode, padding));
            if (padding != PaddingMode.ISO10126)
            {
                byte[] packet = await File.ReadAllBytesAsync(encrypted);
                var context = new SymmetricCipherContext(CipherFactory.Create(algorithm), key, mode, padding,
                    packet.AsSpan(16, 16).ToArray(),
                    new BigInteger(packet.AsSpan(32, 16), isUnsigned: true, isBigEndian: false));
                Equal(await context.EncryptAsync(data), packet.AsSpan(64, packet.Length - 96).ToArray(),
                    "Chunked encryption matches whole-message encryption");
            }
            await FileEncryption.DecryptAsync(encrypted, restored, key);
            Equal(data, await File.ReadAllBytesAsync(restored), "File, full mode/padding matrix and chunk continuity");
            File.Delete(encrypted);
            File.Delete(restored);
        }
        foreach (CipherAlgorithm algorithm in Enum.GetValues<CipherAlgorithm>())
        foreach (int size in new[] { 16, 24, 32 })
        foreach (int length in new[] { 0, 1, 15, 16, 17, 65535, 65536, 65537 })
        {
            byte[] data = new byte[length];
            byte[] key = Bytes(size);
            await File.WriteAllBytesAsync(source, data);
            await FileEncryption.EncryptAsync(source, encrypted, key, new(algorithm, CipherMode.CBC, PaddingMode.Zeros));
            await FileEncryption.DecryptAsync(encrypted, restored, key);
            Equal(data, await File.ReadAllBytesAsync(restored), "Zero files and exact original lengths");
            File.Delete(encrypted);
            File.Delete(restored);
        }
        byte[] original = Bytes(257);
        byte[] rightKey = Bytes(16);
        await File.WriteAllBytesAsync(source, original);
        await FileEncryption.EncryptAsync(source, encrypted, rightKey, new(CipherAlgorithm.Serpent));
        await ThrowsAsync<CryptographicException>(() => FileEncryption.DecryptAsync(encrypted, restored, Bytes(16)));
        Check(!File.Exists(restored), "Wrong key leaves no output");
        byte[] valid = await File.ReadAllBytesAsync(encrypted);
        foreach (int position in new[] { 0, 4, 8, 16, 64, valid.Length - 1 })
        {
            byte[] damaged = (byte[])valid.Clone();
            damaged[position] ^= 1;
            await File.WriteAllBytesAsync(encrypted, damaged);
            await ThrowsAsync<CryptographicException>(() => FileEncryption.DecryptAsync(encrypted, restored, rightKey));
            Check(!File.Exists(restored), "Tampered file leaves no output");
        }
        await File.WriteAllBytesAsync(encrypted, valid[..^1]);
        await ThrowsAsync<CryptographicException>(() => FileEncryption.DecryptAsync(encrypted, restored, rightKey));
        await File.WriteAllBytesAsync(encrypted, valid);
        await FileEncryption.DecryptAsync(encrypted, restored, rightKey);
        await ThrowsAsync<IOException>(() => FileEncryption.DecryptAsync(encrypted, restored, rightKey));
        Equal(original, await File.ReadAllBytesAsync(restored), "Existing output preserved");
        await ThrowsAsync<ArgumentException>(() => FileEncryption.EncryptAsync(source, source, rightKey, new(CipherAlgorithm.Camellia)));
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        string cancelledPath = Path.Combine(directory, "cancelled.c7f");
        await ThrowsAsync<OperationCanceledException>(() => FileEncryption.EncryptAsync(source, cancelledPath,
            rightKey, new(CipherAlgorithm.Camellia), cancelled.Token));
        Check(!File.Exists(cancelledPath), "Cancelled output not committed");
        Check(!Directory.EnumerateFiles(directory, "*.tmp").Any(), "No temporary files after errors");
    }

    private static async Task TestServerAsync(string directory)
    {
        string storage = Path.Combine(directory, "server-data");
        WebApplication server = await StartServerAsync(storage);
        Guid persistentId = Guid.Empty;
        byte[] persistentData = [];
        string oldToken = "";
        const string password = "Coursework7-test-password";
        try
        {
            string url = Address(server);
            using var raw = new HttpClient { BaseAddress = new Uri(url) };
            using var alice = new StorageClient(url);
            using var bob = new StorageClient(url);
            await StatusAsync(raw.GetAsync("/api/files"), HttpStatusCode.Unauthorized);
            await alice.RegisterAsync("Alice", password);
            await bob.RegisterAsync("Bob", password);
            await ApiFailsAsync(() => alice.RegisterAsync("alice", password), HttpStatusCode.Conflict);
            await ApiFailsAsync(() => alice.LoginAsync("Alice", "wrong-password"), HttpStatusCode.Unauthorized);
            await alice.LoginAsync("Alice", password);
            await bob.LoginAsync("Bob", password);
            Check((await alice.ListAsync()).Length == 0, "New account empty");
            using (HttpResponseMessage login = await raw.PostAsJsonAsync("/api/auth/login", new Credentials("Alice", password)))
                oldToken = (await login.Content.ReadFromJsonAsync<AuthResponse>())!.Token;
            raw.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", oldToken);
            foreach (string body in new[] { "null", "{}", "{", "{\"login\":null,\"password\":null}" })
                await StatusAsync(raw.PostAsync("/api/auth/register", new StringContent(body,
                    System.Text.Encoding.UTF8, "application/json")), HttpStatusCode.BadRequest);
            await StatusAsync(raw.PostAsJsonAsync("/api/auth/register", new Credentials("../bad", password)), HttpStatusCode.BadRequest);
            await StatusAsync(raw.PostAsJsonAsync("/api/auth/register", new Credentials("Short", "1")), HttpStatusCode.BadRequest);
            await StatusAsync(raw.PostAsync("/api/auth/login", new StringContent("not-json")), HttpStatusCode.UnsupportedMediaType);
            await StatusAsync(raw.PostAsync("/api/auth/login", new StringContent("{\"login\":\"Alice\",\"password\":\""
                + new string('a', 9000) + "\"}", System.Text.Encoding.UTF8, "application/json")), HttpStatusCode.RequestEntityTooLarge);

            var registrations = await Task.WhenAll(
                raw.PostAsJsonAsync("/api/auth/register", new Credentials("Concurrent", password)),
                raw.PostAsJsonAsync("/api/auth/register", new Credentials("concurrent", password)));
            Check(registrations.Count(x => x.StatusCode == HttpStatusCode.Created) == 1
                && registrations.Count(x => x.StatusCode == HttpStatusCode.Conflict) == 1, "Concurrent duplicate registration");
            foreach (var response in registrations) response.Dispose();

            string source = Path.Combine(directory, "network-source.bin");
            string cipherPath = Path.Combine(directory, "network.c7f");
            string downloaded = Path.Combine(directory, "network-downloaded.c7f");
            string restored = Path.Combine(directory, "network-restored.bin");
            foreach (CipherAlgorithm algorithm in Enum.GetValues<CipherAlgorithm>())
            {
                byte[] content = Bytes(1024 * 1024 + 3);
                byte[] key = Bytes(24);
                await File.WriteAllBytesAsync(source, content);
                await FileEncryption.EncryptAsync(source, cipherPath, key, new(algorithm));
                StoredFile uploaded = await alice.UploadAsync(cipherPath, "Мой файл " + algorithm + ".bin");
                Check(uploaded.Size == new FileInfo(cipherPath).Length && uploaded.Path.StartsWith('/'), "Size and storage-root path");
                Check((await alice.ListAsync()).Length == 1 && (await bob.ListAsync()).Length == 0, "User file lists isolated");
                await ApiFailsAsync(() => bob.DownloadAsync(uploaded.Id, downloaded), HttpStatusCode.NotFound);
                await ApiFailsAsync(() => bob.DeleteAsync(uploaded.Id), HttpStatusCode.NotFound);
                await ApiFailsAsync(() => alice.UploadAsync(cipherPath, "../escape.bin"), HttpStatusCode.BadRequest);
                await alice.DownloadAsync(uploaded.Id, downloaded);
                Equal(await File.ReadAllBytesAsync(cipherPath), await File.ReadAllBytesAsync(downloaded), "Server stores exact ciphertext");
                await FileEncryption.DecryptAsync(downloaded, restored, key);
                Equal(content, await File.ReadAllBytesAsync(restored), "End-to-end file over HTTP");
                if (algorithm == CipherAlgorithm.Serpent)
                {
                    persistentId = uploaded.Id;
                    persistentData = await File.ReadAllBytesAsync(cipherPath);
                }
                else
                {
                    await alice.DeleteAsync(uploaded.Id);
                    await ApiFailsAsync(() => alice.DeleteAsync(uploaded.Id), HttpStatusCode.NotFound);
                    await ApiFailsAsync(() => alice.DownloadAsync(uploaded.Id, Path.Combine(directory, "missing.c7f")), HttpStatusCode.NotFound);
                }
                File.Delete(cipherPath);
                File.Delete(downloaded);
                File.Delete(restored);
            }
            string accounts = await File.ReadAllTextAsync(Path.Combine(storage, "users.json"));
            Check(!accounts.Contains(password) && accounts.Contains("PasswordHash"), "Passwords hashed on disk");
            string upload = Path.Combine(directory, "parallel-upload.c7f");
            await File.WriteAllBytesAsync(upload, persistentData);
            StoredFile[] simultaneous = await Task.WhenAll(Enumerable.Range(0, 4)
                .Select(i => alice.UploadAsync(upload, "parallel-" + i + ".bin")));
            Check((await alice.ListAsync()).Length == 5, "Parallel uploads preserved");
            await Task.WhenAll(simultaneous.Select(x => alice.DeleteAsync(x.Id)));
            Check((await alice.ListAsync()).Length == 1, "Parallel deletions preserved persistent file");
            await bob.LogoutAsync();
            await ApiFailsAsync(() => bob.ListAsync(), HttpStatusCode.Unauthorized);
            using var logout = await raw.PostAsync("/api/auth/logout", null);
            Check(logout.StatusCode == HttpStatusCode.NoContent, "Logout accepted");
            await StatusAsync(raw.GetAsync("/api/files"), HttpStatusCode.Unauthorized);
            using HttpResponseMessage loginAgain = await raw.PostAsJsonAsync("/api/auth/login", new Credentials("Alice", password));
            oldToken = (await loginAgain.Content.ReadFromJsonAsync<AuthResponse>())!.Token;
            Check(!Directory.EnumerateFiles(storage, "*.upload", SearchOption.AllDirectories).Any(), "No incomplete uploads");
        }
        finally
        {
            await server.StopAsync();
            await server.DisposeAsync();
        }
        server = await StartServerAsync(storage);
        try
        {
            using var alice = new StorageClient(Address(server));
            await alice.LoginAsync("alice", password);
            Check((await alice.ListAsync()).Single().Id == persistentId, "Files and users survive restart");
            string restored = Path.Combine(directory, "after-restart.c7f");
            await alice.DownloadAsync(persistentId, restored);
            Equal(persistentData, await File.ReadAllBytesAsync(restored), "Ciphertext survives restart");
            using var raw = new HttpClient { BaseAddress = new Uri(Address(server)) };
            raw.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", oldToken);
            await StatusAsync(raw.GetAsync("/api/files"), HttpStatusCode.Unauthorized);
            await alice.DeleteAsync(persistentId);
            Check((await alice.ListAsync()).Length == 0, "Delete after restart");
        }
        finally
        {
            await server.StopAsync();
            await server.DisposeAsync();
        }
    }

    private static async Task<WebApplication> StartServerAsync(string storage)
    {
        var app = ServerApp.Build(["--urls", "http://127.0.0.1:0", "--Storage:Directory", storage,
            "--Logging:LogLevel:Default", "Warning"]);
        await app.StartAsync();
        return app;
    }

    private static string Address(WebApplication server) => server.Services.GetRequiredService<IServer>()
        .Features.Get<IServerAddressesFeature>()!.Addresses.Single();

    private static SymmetricCipherContext Context(CipherAlgorithm algorithm, byte[] key, CipherMode mode, PaddingMode padding)
        => new(CipherFactory.Create(algorithm), key, mode, padding, IV, new BigInteger(17));

    private static byte[] Bytes(int count)
    {
        byte[] data = new byte[count];
        Random.NextBytes(data);
        return data;
    }

    private static void Check(bool condition, string name)
    {
        if (!condition) throw new Exception("Проверка не пройдена: " + name);
        checks++;
    }

    private static void Equal(byte[] expected, byte[] actual, string name) => Check(expected.SequenceEqual(actual), name);

    private static void Throws<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { checks++; return; }
        throw new Exception("Ожидалась ошибка " + typeof(T).Name);
    }

    private static async Task ThrowsAsync<T>(Func<Task> action) where T : Exception
    {
        try { await action(); }
        catch (T) { checks++; return; }
        throw new Exception("Ожидалась ошибка " + typeof(T).Name);
    }

    private static async Task ApiFailsAsync(Func<Task> action, HttpStatusCode expected)
    {
        try { await action(); }
        catch (ApiException error) when (error.Status == expected) { checks++; return; }
        throw new Exception("Ожидался HTTP статус " + (int)expected);
    }

    private static async Task StatusAsync(Task<HttpResponseMessage> action, HttpStatusCode expected)
    {
        using HttpResponseMessage response = await action;
        Check(response.StatusCode == expected, "HTTP " + (int)expected + ", got " + (int)response.StatusCode);
    }

    private sealed record Vector(string Algorithm, string Key, string Plaintext, string Ciphertext);
    private sealed record ModeVector(string Algorithm, string Mode, string Key, string IV, string Plaintext, string Ciphertext);
}
