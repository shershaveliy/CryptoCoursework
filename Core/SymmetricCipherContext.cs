using System.Numerics;
using System.Security.Cryptography;

namespace CryptoCoursework7.Core;

public sealed class SymmetricCipherContext
{
    private const int BufferSize = 64 * 1024;
    private readonly ISymmetricCipher cipher;
    private readonly CipherMode mode;
    private readonly PaddingMode padding;
    private readonly byte[] iv;
    private readonly BigInteger delta;

    private sealed class OperationState(byte[] iv)
    {
        public byte[] Previous = (byte[])iv.Clone();
        public byte[] PreviousPlain = new byte[iv.Length];
        public long BlockIndex;
    }

    public SymmetricCipherContext(ISymmetricCipher cipher, byte[] key, CipherMode mode,
        PaddingMode padding, byte[]? iv = null, BigInteger? delta = null)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        if (!Enum.IsDefined(mode) || !Enum.IsDefined(padding))
            throw new ArgumentException("Неизвестный режим или набивка.");
        if (cipher.BlockSize != 16) throw new ArgumentException("Ожидается блок из 16 байтов.");
        if (mode != CipherMode.ECB && (iv == null || iv.Length != cipher.BlockSize))
            throw new ArgumentException("IV должен содержать 16 байтов.");
        this.cipher = cipher;
        this.mode = mode;
        this.padding = padding;
        this.iv = mode == CipherMode.ECB ? new byte[cipher.BlockSize] : (byte[])iv!.Clone();
        this.delta = mode == CipherMode.RandomDelta
            ? delta ?? throw new ArgumentException("Для RandomDelta требуется delta.") : BigInteger.One;
        if (this.delta <= 0 || this.delta >= (BigInteger.One << 128) || this.delta.IsEven)
            throw new ArgumentException("Delta должна быть положительной нечётной величиной до 128 бит.");
        cipher.SetKey(key);
    }

    public long GetEncryptedLength(long length)
    {
        if (length < 0) throw new ArgumentOutOfRangeException(nameof(length));
        int count = cipher.BlockSize - (int)(length % cipher.BlockSize);
        if (padding == PaddingMode.Zeros && count == cipher.BlockSize) count = 0;
        return checked(length + count);
    }

    public Task<byte[]> EncryptAsync(byte[] data, CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Task.Run(() => TransformBlocks(ApplyPadding(data), false, new OperationState(iv), token), token);
    }

    public Task<byte[]> DecryptAsync(byte[] data, int originalLength, CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (GetEncryptedLength(originalLength) != data.Length)
            throw new ArgumentException("Исходная длина не соответствует шифртексту.");
        return Task.Run(() => RemovePadding(
            TransformBlocks(data, true, new OperationState(iv), token), originalLength), token);
    }

    public async Task TransformAsync(Stream input, Stream output, bool decrypt, long originalLength,
        CancellationToken token = default)
    {
        long remaining = decrypt ? GetEncryptedLength(originalLength) : originalLength;
        long written = 0;
        var state = new OperationState(iv);
        byte[] buffer = new byte[BufferSize];
        if (!decrypt && remaining == 0)
        {
            byte[] encrypted = TransformBlocks(ApplyPadding([]), false, state, token);
            await output.WriteAsync(encrypted, token);
            return;
        }
        while (remaining > 0)
        {
            int count = (int)Math.Min(buffer.Length, remaining);
            await input.ReadExactlyAsync(buffer.AsMemory(0, count), token);
            remaining -= count;
            byte[] data = buffer.AsSpan(0, count).ToArray();
            if (!decrypt && remaining == 0) data = ApplyPadding(data);
            byte[] transformed = await Task.Run(() => TransformBlocks(data, decrypt, state, token), token);
            if (decrypt && remaining == 0)
                transformed = RemovePadding(transformed, checked((int)(originalLength - written)));
            await output.WriteAsync(transformed, token);
            written += transformed.Length;
        }
        long expected = decrypt ? originalLength : GetEncryptedLength(originalLength);
        if (written != expected) throw new IOException("Не совпала длина результата.");
    }

    private byte[] TransformBlocks(byte[] data, bool decrypt, OperationState state, CancellationToken token)
    {
        if (data.Length % cipher.BlockSize != 0) throw new ArgumentException("Шифртекст содержит неполный блок.");
        byte[] result = new byte[data.Length];
        int count = data.Length / cipher.BlockSize;
        void Process(int i)
        {
            token.ThrowIfCancellationRequested();
            int offset = i * cipher.BlockSize;
            byte[] block = data.AsSpan(offset, cipher.BlockSize).ToArray();
            byte[] transformed;
            switch (mode)
            {
                case CipherMode.ECB:
                    transformed = decrypt ? cipher.Decrypt(block) : cipher.Encrypt(block);
                    break;
                case CipherMode.CBC:
                    if (decrypt)
                    {
                        byte[] previous = i == 0 ? state.Previous : data.AsSpan(offset - 16, 16).ToArray();
                        transformed = Xor(cipher.Decrypt(block), previous);
                    }
                    else
                    {
                        transformed = cipher.Encrypt(Xor(block, state.Previous));
                        state.Previous = transformed;
                    }
                    break;
                case CipherMode.PCBC:
                    if (decrypt)
                    {
                        transformed = Xor(Xor(cipher.Decrypt(block), state.Previous), state.PreviousPlain);
                        state.Previous = block;
                        state.PreviousPlain = transformed;
                    }
                    else
                    {
                        transformed = cipher.Encrypt(Xor(Xor(block, state.Previous), state.PreviousPlain));
                        state.Previous = transformed;
                        state.PreviousPlain = block;
                    }
                    break;
                case CipherMode.CFB:
                    if (decrypt)
                    {
                        byte[] previous = i == 0 ? state.Previous : data.AsSpan(offset - 16, 16).ToArray();
                        transformed = Xor(block, cipher.Encrypt(previous));
                    }
                    else
                    {
                        transformed = Xor(block, cipher.Encrypt(state.Previous));
                        state.Previous = transformed;
                    }
                    break;
                case CipherMode.OFB:
                    state.Previous = cipher.Encrypt(state.Previous);
                    transformed = Xor(block, state.Previous);
                    break;
                case CipherMode.CTR:
                case CipherMode.RandomDelta:
                    BigInteger start = new(iv, isUnsigned: true, isBigEndian: false);
                    BigInteger value = (start + (state.BlockIndex + i) * delta) & ((BigInteger.One << 128) - 1);
                    byte[] counter = value.ToByteArray(isUnsigned: true, isBigEndian: false);
                    Array.Resize(ref counter, 16);
                    transformed = Xor(block, cipher.Encrypt(counter));
                    break;
                default:
                    throw new ArgumentException("Неизвестный режим.");
            }
            transformed.CopyTo(result, offset);
        }

        bool parallel = mode == CipherMode.ECB || mode == CipherMode.CTR || mode == CipherMode.RandomDelta
                     || (decrypt && (mode == CipherMode.CBC || mode == CipherMode.CFB));
        if (parallel && count >= 32)
            Parallel.For(0, count, new ParallelOptions { CancellationToken = token }, Process);
        else
            for (int i = 0; i < count; i++) Process(i);
        if (decrypt && count > 0 && (mode == CipherMode.CBC || mode == CipherMode.CFB))
            state.Previous = data.AsSpan(data.Length - 16, 16).ToArray();
        state.BlockIndex = checked(state.BlockIndex + count);
        return result;
    }

    private byte[] ApplyPadding(byte[] data)
    {
        int count = checked((int)(GetEncryptedLength(data.Length) - data.Length));
        byte[] result = new byte[checked(data.Length + count)];
        data.CopyTo(result, 0);
        if (count == 0 || padding == PaddingMode.Zeros) return result;
        if (padding == PaddingMode.PKCS7) result.AsSpan(data.Length).Fill((byte)count);
        if (padding == PaddingMode.ISO10126) RandomNumberGenerator.Fill(result.AsSpan(data.Length, count - 1));
        result[^1] = (byte)count;
        return result;
    }

    private byte[] RemovePadding(byte[] data, int originalLength)
    {
        if (originalLength < 0 || originalLength > data.Length)
            throw new CryptographicException("Некорректная исходная длина.");
        int count = data.Length - originalLength;
        if (padding == PaddingMode.Zeros)
        {
            if (count >= 16 || data.AsSpan(originalLength).IndexOfAnyExcept((byte)0) >= 0)
                throw new CryptographicException("Некорректная Zeros набивка.");
        }
        else
        {
            if (count < 1 || count > 16 || data[^1] != count)
                throw new CryptographicException("Некорректная длина набивки.");
            if (padding == PaddingMode.PKCS7 && data.AsSpan(originalLength).IndexOfAnyExcept((byte)count) >= 0)
                throw new CryptographicException("Некорректная PKCS7 набивка.");
            if (padding == PaddingMode.AnsiX923 && data.AsSpan(originalLength, count - 1).IndexOfAnyExcept((byte)0) >= 0)
                throw new CryptographicException("Некорректная ANSI X9.23 набивка.");
        }
        return data.AsSpan(0, originalLength).ToArray();
    }

    private static byte[] Xor(byte[] left, byte[] right)
    {
        byte[] result = new byte[left.Length];
        for (int i = 0; i < result.Length; i++) result[i] = (byte)(left[i] ^ right[i]);
        return result;
    }
}
