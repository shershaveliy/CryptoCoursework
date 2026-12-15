using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace CryptoCoursework7.Core;

public sealed record EncryptionSettings(CipherAlgorithm Algorithm, CipherMode Mode = CipherMode.CBC,
    PaddingMode Padding = PaddingMode.PKCS7);

public static class FileEncryption
{
    private const int HeaderSize = 64;
    private const int TagSize = 32;

    public static async Task EncryptAsync(string inputPath, string outputPath, byte[] key,
        EncryptionSettings settings, CancellationToken token = default)
    {
        CipherFactory.ValidateKey(key);
        ValidatePaths(inputPath, outputPath);
        string temporary = outputPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await using (FileStream input = OpenRead(inputPath))
            await using (FileStream output = OpenNew(temporary))
            {
                long originalLength = input.Length;
                byte[] iv = RandomNumberGenerator.GetBytes(16);
                byte[] deltaBytes = RandomNumberGenerator.GetBytes(16);
                deltaBytes[0] |= 1;
                BigInteger delta = new(deltaBytes, isUnsigned: true, isBigEndian: false);
                var context = new SymmetricCipherContext(CipherFactory.Create(settings.Algorithm), key,
                    settings.Mode, settings.Padding, iv, delta);
                byte[] header = new byte[HeaderSize];
                "C7F1"u8.CopyTo(header);
                header[4] = (byte)settings.Algorithm;
                header[5] = (byte)settings.Mode;
                header[6] = (byte)settings.Padding;
                header[7] = (byte)key.Length;
                BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(8), originalLength);
                iv.CopyTo(header, 16);
                deltaBytes.CopyTo(header, 32);
                await output.WriteAsync(header, token);
                await context.TransformAsync(input, output, false, originalLength, token);
                if (input.Position != originalLength || input.Length != originalLength)
                    throw new IOException("Исходный файл изменился.");
            }
            byte[] tag;
            await using (FileStream encrypted = OpenRead(temporary))
                tag = await ComputeTagAsync(encrypted, encrypted.Length, key, token);
            await using (FileStream append = new(temporary, FileMode.Append, FileAccess.Write, FileShare.None,
                65536, FileOptions.Asynchronous))
                await append.WriteAsync(tag, token);
            File.Move(temporary, outputPath);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    public static async Task DecryptAsync(string inputPath, string outputPath, byte[] key,
        CancellationToken token = default)
    {
        CipherFactory.ValidateKey(key);
        ValidatePaths(inputPath, outputPath);
        string temporary = outputPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await using (FileStream input = OpenRead(inputPath))
            {
                if (input.Length < HeaderSize + TagSize) throw new InvalidDataException("Файл слишком короткий.");
                byte[] expected = await ComputeTagAsync(input, input.Length - TagSize, key, token);
                byte[] actual = new byte[TagSize];
                await input.ReadExactlyAsync(actual, token);
                if (!CryptographicOperations.FixedTimeEquals(expected, actual))
                    throw new CryptographicException("Неверный ключ или файл повреждён.");
                input.Position = 0;
                byte[] header = new byte[HeaderSize];
                await input.ReadExactlyAsync(header, token);
                if (!header.AsSpan(0, 4).SequenceEqual("C7F1"u8)
                    || header[7] != key.Length || header.AsSpan(48).IndexOfAnyExcept((byte)0) >= 0)
                    throw new InvalidDataException("Неизвестный формат файла.");
                var algorithm = (CipherAlgorithm)header[4];
                var mode = (CipherMode)header[5];
                var padding = (PaddingMode)header[6];
                long length = BinaryPrimitives.ReadInt64BigEndian(header.AsSpan(8));
                var context = new SymmetricCipherContext(CipherFactory.Create(algorithm), key, mode, padding,
                    header.AsSpan(16, 16).ToArray(),
                    new BigInteger(header.AsSpan(32, 16), isUnsigned: true, isBigEndian: false));
                if (length < 0 || context.GetEncryptedLength(length) != input.Length - HeaderSize - TagSize)
                    throw new InvalidDataException("Некорректная длина файла.");
                await using FileStream output = OpenNew(temporary);
                await context.TransformAsync(input, output, true, length, token);
            }
            File.Move(temporary, outputPath);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private static async Task<byte[]> ComputeTagAsync(Stream input, long length, byte[] key, CancellationToken token)
    {
        byte[] macKey = HMACSHA256.HashData(key, "CryptoCoursework7/FileMAC/v1"u8);
        using var hash = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
        CryptographicOperations.ZeroMemory(macKey);
        byte[] buffer = new byte[65536];
        while (length > 0)
        {
            int count = (int)Math.Min(buffer.Length, length);
            await input.ReadExactlyAsync(buffer.AsMemory(0, count), token);
            hash.AppendData(buffer, 0, count);
            length -= count;
        }
        return hash.GetHashAndReset();
    }

    public static FileStream OpenRead(string path) => new(path, FileMode.Open, FileAccess.Read,
        FileShare.Read, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan);

    private static FileStream OpenNew(string path) => new(path, FileMode.CreateNew, FileAccess.Write,
        FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan);

    private static void ValidatePaths(string inputPath, string outputPath)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(Path.GetFullPath(inputPath), Path.GetFullPath(outputPath), comparison))
            throw new ArgumentException("Пути источника и результата должны различаться.");
        if (File.Exists(outputPath)) throw new IOException("Файл результата уже существует. Выберите другое имя.");
    }
}
