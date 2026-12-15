using System.Net;
using System.Security.Cryptography;
using System.Text;
using CryptoCoursework7.Core;
using CipherMode = CryptoCoursework7.Core.CipherMode;
using PaddingMode = CryptoCoursework7.Core.PaddingMode;

namespace CryptoCoursework7.Client;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        Console.InputEncoding = Encoding.UTF8;
        Console.OutputEncoding = Encoding.UTF8;
        if (args.Length != 0 && (args.Length != 2 || args[0] != "--server"))
        {
            Console.WriteLine("Запуск: dotnet run --project Client -- --server http://127.0.0.1:5087");
            return 1;
        }
        string server = args.Length == 2 ? args[1] : "http://127.0.0.1:5087";
        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
        try
        {
            using var client = new StorageClient(server);
            Color("КРИПТОХРАНИЛИЩЕ · ВАРИАНТ 7", ConsoleColor.Cyan);
            Console.WriteLine("Camellia / Serpent · шифрование на вашем компьютере");
            Console.WriteLine("Сервер: " + server);
            while (!stop.IsCancellationRequested)
            {
                Console.WriteLine();
                Color(client.Login == null ? "Вход в хранилище" : "Пользователь: " + client.Login, ConsoleColor.Cyan);
                Console.WriteLine(client.Login == null
                    ? "1 — Регистрация   2 — Вход   0 — Выход"
                    : "1 — Мои файлы   2 — Загрузить   3 — Скачать\n4 — Удалить      5 — Выйти из аккаунта   0 — Выход");
                string choice = Read("Выбор");
                if (choice == "0") break;
                try
                {
                    if (client.Login == null)
                    {
                        switch (choice)
                        {
                            case "1":
                                string login = Read("Логин");
                                string password = ReadPassword("Пароль (8–128 символов)");
                                if (password != ReadPassword("Повторите пароль"))
                                    throw new ArgumentException("Пароли не совпадают.");
                                await client.RegisterAsync(login, password, stop.Token);
                                Color("Регистрация завершена. Теперь войдите.", ConsoleColor.Green);
                                break;
                            case "2":
                                await client.LoginAsync(Read("Логин"), ReadPassword("Пароль"), stop.Token);
                                Color("Вход выполнен.", ConsoleColor.Green);
                                break;
                            default: Console.WriteLine("Выберите пункт меню."); break;
                        }
                    }
                    else
                    {
                        switch (choice)
                        {
                            case "1": ShowFiles(await client.ListAsync(stop.Token)); break;
                            case "2": await UploadAsync(client, stop.Token); break;
                            case "3": await DownloadAsync(client, stop.Token); break;
                            case "4":
                                StoredFile? file = await SelectFileAsync(client, stop.Token);
                                if (file != null && Read("Удалить «" + file.Name + "»? (да/нет)") == "да")
                                {
                                    await client.DeleteAsync(file.Id, stop.Token);
                                    Color("Файл удалён.", ConsoleColor.Green);
                                }
                                break;
                            case "5": await client.LogoutAsync(stop.Token); break;
                            default: Console.WriteLine("Выберите пункт меню."); break;
                        }
                    }
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
                catch (EndOfStreamException) { break; }
                catch (ApiException error)
                {
                    if (error.Status == HttpStatusCode.Unauthorized) client.ClearSession();
                    Color(error.Message, ConsoleColor.Red);
                }
                catch (HttpRequestException)
                {
                    Color("Не удалось связаться с сервером. Проверьте адрес и запустите сервер.", ConsoleColor.Red);
                }
                catch (Exception error) { Color("Ошибка: " + error.Message, ConsoleColor.Red); }
            }
            Console.WriteLine("До свидания.");
            return 0;
        }
        catch (EndOfStreamException) { return 0; }
        catch (Exception error)
        {
            Color("Ошибка: " + error.Message, ConsoleColor.Red);
            return 1;
        }
    }

    private static async Task UploadAsync(StorageClient client, CancellationToken token)
    {
        string path = ReadPath("Путь к исходному файлу");
        if (!File.Exists(path)) throw new FileNotFoundException("Исходный файл не найден.");
        Console.WriteLine("Алгоритм: 1 — Camellia, 2 — Serpent");
        var algorithm = (CipherAlgorithm)ReadNumber("Алгоритм [1]", 1, 2, 1);
        Console.WriteLine("Режим: 1 — ECB, 2 — CBC, 3 — PCBC, 4 — CFB, 5 — OFB, 6 — CTR, 7 — RandomDelta");
        var mode = (CipherMode)(ReadNumber("Режим [2]", 1, 7, 2) - 1);
        Console.WriteLine("Набивка: 1 — Zeros, 2 — ANSI X9.23, 3 — PKCS7, 4 — ISO10126");
        var padding = (PaddingMode)(ReadNumber("Набивка [3]", 1, 4, 3) - 1);
        string hex = Read("Ключ HEX (16/24/32 байта); Enter — создать ключ на 256 бит");
        byte[] key = hex.Length == 0 ? RandomNumberGenerator.GetBytes(32) : ParseKey(hex);
        if (hex.Length == 0)
        {
            Color("Сохраните этот ключ для скачивания:", ConsoleColor.Yellow);
            Console.WriteLine(Convert.ToHexString(key));
        }
        string temporary = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".c7f");
        try
        {
            Console.WriteLine("Шифрование файла…");
            await FileEncryption.EncryptAsync(path, temporary, key, new EncryptionSettings(algorithm, mode, padding), token);
            Console.WriteLine("Отправка на сервер…");
            StoredFile file = await client.UploadAsync(temporary, Path.GetFileName(path), token);
            Color("Загружено: " + file.Name + " · " + file.Size + " байт на сервере", ConsoleColor.Green);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private static async Task DownloadAsync(StorageClient client, CancellationToken token)
    {
        StoredFile? file = await SelectFileAsync(client, token);
        if (file == null) return;
        string output = ReadPath("Куда сохранить (полный путь с именем файла)");
        if (File.Exists(output)) throw new IOException("Файл уже существует. Выберите другое имя.");
        byte[] key = ParseKey(Read("Ключ HEX"));
        string temporary = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".c7f");
        try
        {
            Console.WriteLine("Скачивание файла…");
            await client.DownloadAsync(file.Id, temporary, token);
            Console.WriteLine("Проверка целостности и дешифрование…");
            await FileEncryption.DecryptAsync(temporary, output, key, token);
            Color("Сохранено: " + Path.GetFullPath(output), ConsoleColor.Green);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private static async Task<StoredFile?> SelectFileAsync(StorageClient client, CancellationToken token)
    {
        StoredFile[] files = await client.ListAsync(token);
        ShowFiles(files);
        if (files.Length == 0) return null;
        int number = ReadNumber("Номер файла (0 — назад)", 0, files.Length);
        return number == 0 ? null : files[number - 1];
    }

    private static void ShowFiles(StoredFile[] files)
    {
        if (files.Length == 0) { Console.WriteLine("В хранилище пока нет файлов."); return; }
        for (int i = 0; i < files.Length; i++)
        {
            StoredFile file = files[i];
            Console.WriteLine($"{i + 1,3}. {file.Name}  |  {file.Size:N0} байт  |  {file.UploadedAt.ToLocalTime():dd.MM.yyyy HH:mm}");
            Console.WriteLine("     " + file.Path);
        }
    }

    private static byte[] ParseKey(string text)
    {
        byte[] key;
        try { key = Convert.FromHexString(string.Concat(text.Where(c => !char.IsWhiteSpace(c)))); }
        catch (FormatException) { throw new ArgumentException("Ключ должен быть HEX-строкой: только 0–9 и A–F."); }
        CipherFactory.ValidateKey(key);
        return key;
    }

    private static string Read(string prompt)
    {
        Console.Write(prompt + ": ");
        return Console.ReadLine()?.Trim() ?? throw new EndOfStreamException();
    }

    private static string ReadPath(string prompt) => Read(prompt).Trim('"');

    private static int ReadNumber(string prompt, int minimum, int maximum, int? fallback = null)
    {
        string text = Read(prompt);
        if (text.Length == 0 && fallback.HasValue) return fallback.Value;
        if (!int.TryParse(text, out int number) || number < minimum || number > maximum)
            throw new ArgumentException($"Введите число от {minimum} до {maximum}.");
        return number;
    }

    private static string ReadPassword(string prompt)
    {
        Console.Write(prompt + ": ");
        if (Console.IsInputRedirected) return Console.ReadLine() ?? throw new EndOfStreamException();
        var value = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(true);
            if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); return value.ToString(); }
            if (key.Key == ConsoleKey.Backspace && value.Length > 0)
            {
                value.Length--;
                Console.Write("\b \b");
            }
            else if (!char.IsControl(key.KeyChar))
            {
                if (value.Length == 128) continue;
                value.Append(key.KeyChar);
                Console.Write('*');
            }
        }
    }

    private static void Color(string text, ConsoleColor color)
    {
        if (!Console.IsOutputRedirected) Console.ForegroundColor = color;
        Console.WriteLine(text);
        if (!Console.IsOutputRedirected) Console.ResetColor();
    }
}
