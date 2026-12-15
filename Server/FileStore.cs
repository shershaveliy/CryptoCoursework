using System.Text.Json;
using CryptoCoursework7.Core;

namespace CryptoCoursework7.Server;

public sealed class FileStore(string directory)
{
    private readonly SemaphoreSlim gate = new(1, 1);

    public async Task<StoredFile> AddAsync(Guid owner, string name, Stream input, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 180 || name is "." or ".."
            || name.Any(c => char.IsControl(c) || "/\\:*?\"<>|".Contains(c)))
            throw new HttpProblem(400, "Некорректное имя файла.");
        string folder = GetFolder(owner);
        Directory.CreateDirectory(folder);
        Guid id = Guid.NewGuid();
        string path = GetPath(owner, id);
        string temporary = path + ".upload";
        try
        {
            long size;
            await using (FileStream output = new(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                await input.CopyToAsync(output, 65536, token);
                size = output.Length;
            }
            if (size < 96) throw new HttpProblem(400, "Зашифрованный файл слишком короткий.");
            var file = new StoredFile(id, name, "/" + id.ToString("N") + ".c7f", size, DateTimeOffset.UtcNow);
            await gate.WaitAsync(token);
            try
            {
                await File.WriteAllTextAsync(path + ".json.tmp", JsonSerializer.Serialize(file), token);
                File.Move(temporary, path);
                File.Move(path + ".json.tmp", path + ".json");
            }
            catch
            {
                if (File.Exists(path)) File.Delete(path);
                throw;
            }
            finally { gate.Release(); }
            return file;
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
            if (File.Exists(path + ".json.tmp")) File.Delete(path + ".json.tmp");
        }
    }

    public async Task<StoredFile[]> ListAsync(Guid owner, CancellationToken token)
    {
        await gate.WaitAsync(token);
        try
        {
            string folder = GetFolder(owner);
            if (!Directory.Exists(folder)) return [];
            var result = new List<StoredFile>();
            foreach (string metadata in Directory.EnumerateFiles(folder, "*.c7f.json"))
            {
                var file = JsonSerializer.Deserialize<StoredFile>(await File.ReadAllTextAsync(metadata, token))
                    ?? throw new InvalidDataException("Повреждены метаданные файла.");
                if (File.Exists(GetPath(owner, file.Id))) result.Add(file);
            }
            return result.OrderBy(x => x.UploadedAt).ThenBy(x => x.Id).ToArray();
        }
        finally { gate.Release(); }
    }

    public async Task<FileStream> OpenAsync(Guid owner, Guid id, CancellationToken token)
    {
        await gate.WaitAsync(token);
        try
        {
            string path = GetPath(owner, id);
            RequireFile(path);
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
        }
        finally { gate.Release(); }
    }

    public async Task DeleteAsync(Guid owner, Guid id, CancellationToken token)
    {
        await gate.WaitAsync(token);
        try
        {
            string path = GetPath(owner, id);
            RequireFile(path);
            File.Delete(path);
            File.Delete(path + ".json");
        }
        finally { gate.Release(); }
    }

    private string GetFolder(Guid owner) => Path.Combine(directory, "files", owner.ToString("N"));
    private string GetPath(Guid owner, Guid id) => Path.Combine(GetFolder(owner), id.ToString("N") + ".c7f");

    private static void RequireFile(string path)
    {
        if (!File.Exists(path) || !File.Exists(path + ".json"))
            throw new HttpProblem(404, "Файл не найден.");
    }
}
