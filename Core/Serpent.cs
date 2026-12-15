using System.Buffers.Binary;
using System.Numerics;

namespace CryptoCoursework7.Core;

public sealed class Serpent : ISymmetricCipher
{
    public int BlockSize => 16;
    private uint[][] roundKeys = [];
    private static readonly byte[][] S =
    [
        [3,8,15,1,10,6,5,11,14,13,4,2,7,0,9,12],
        [15,12,2,7,9,0,5,10,1,11,14,8,6,13,3,4],
        [8,6,7,9,3,12,10,15,13,1,14,4,0,11,5,2],
        [0,15,11,8,12,9,6,3,13,1,2,4,10,7,5,14],
        [1,15,8,3,12,0,11,6,2,5,4,10,9,14,7,13],
        [15,5,2,11,4,10,9,12,0,3,14,8,13,6,7,1],
        [7,2,12,5,8,4,6,11,14,9,1,15,13,3,10,0],
        [1,13,15,0,14,8,2,11,7,4,12,10,9,3,5,6]
    ];
    private static readonly byte[][] InverseS = CreateInverseS();

    public void SetKey(byte[] key)
    {
        CipherFactory.ValidateKey(key);
        byte[] expanded = new byte[32];
        key.CopyTo(expanded, 0);
        if (key.Length < 32) expanded[key.Length] = 1;
        uint[] words = new uint[140];
        for (int i = 0; i < 8; i++)
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(expanded.AsSpan(4 * i, 4));
        for (int i = 0; i < 132; i++)
            words[i + 8] = BitOperations.RotateLeft(
                words[i] ^ words[i + 3] ^ words[i + 5] ^ words[i + 7] ^ 0x9E3779B9u ^ (uint)i, 11);
        uint[][] keys = new uint[33][];
        for (int i = 0; i < keys.Length; i++)
        {
            uint[] group = new uint[4];
            Array.Copy(words, 8 + 4 * i, group, 0, 4);
            keys[i] = Substitute(group, S[(3 - i) & 7]);
        }
        roundKeys = keys;
    }

    public byte[] Encrypt(byte[] block)
    {
        uint[] state = ReadBlock(block);
        for (int round = 0; round < 32; round++)
        {
            AddKey(state, roundKeys[round]);
            state = Substitute(state, S[round % 8]);
            if (round < 31) LinearTransform(state);
        }
        AddKey(state, roundKeys[32]);
        return WriteBlock(state);
    }

    public byte[] Decrypt(byte[] block)
    {
        uint[] state = ReadBlock(block);
        AddKey(state, roundKeys[32]);
        for (int round = 31; round >= 0; round--)
        {
            if (round < 31) InverseLinearTransform(state);
            state = Substitute(state, InverseS[round % 8]);
            AddKey(state, roundKeys[round]);
        }
        return WriteBlock(state);
    }

    private static uint[] Substitute(uint[] state, byte[] table)
    {
        uint[] result = new uint[4];
        for (int bit = 0; bit < 32; bit++)
        {
            int input = (int)(((state[0] >> bit) & 1)
                       | (((state[1] >> bit) & 1) << 1)
                       | (((state[2] >> bit) & 1) << 2)
                       | (((state[3] >> bit) & 1) << 3));
            uint output = table[input];
            for (int word = 0; word < 4; word++)
                result[word] |= ((output >> word) & 1) << bit;
        }
        return result;
    }

    private static void LinearTransform(uint[] x)
    {
        x[0] = BitOperations.RotateLeft(x[0], 13);
        x[2] = BitOperations.RotateLeft(x[2], 3);
        x[1] ^= x[0] ^ x[2];
        x[3] ^= x[2] ^ (x[0] << 3);
        x[1] = BitOperations.RotateLeft(x[1], 1);
        x[3] = BitOperations.RotateLeft(x[3], 7);
        x[0] ^= x[1] ^ x[3];
        x[2] ^= x[3] ^ (x[1] << 7);
        x[0] = BitOperations.RotateLeft(x[0], 5);
        x[2] = BitOperations.RotateLeft(x[2], 22);
    }

    private static void InverseLinearTransform(uint[] x)
    {
        x[2] = BitOperations.RotateRight(x[2], 22);
        x[0] = BitOperations.RotateRight(x[0], 5);
        x[2] ^= x[3] ^ (x[1] << 7);
        x[0] ^= x[1] ^ x[3];
        x[3] = BitOperations.RotateRight(x[3], 7);
        x[1] = BitOperations.RotateRight(x[1], 1);
        x[3] ^= x[2] ^ (x[0] << 3);
        x[1] ^= x[0] ^ x[2];
        x[2] = BitOperations.RotateRight(x[2], 3);
        x[0] = BitOperations.RotateRight(x[0], 13);
    }

    private static void AddKey(uint[] state, uint[] key)
    {
        for (int i = 0; i < 4; i++) state[i] ^= key[i];
    }

    private uint[] ReadBlock(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        if (roundKeys.Length == 0) throw new InvalidOperationException("Сначала установите ключ.");
        if (block.Length != BlockSize) throw new ArgumentException("Блок должен содержать 16 байтов.");
        uint[] result = new uint[4];
        for (int i = 0; i < 4; i++)
            result[i] = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4 * i, 4));
        return result;
    }

    private static byte[] WriteBlock(uint[] state)
    {
        byte[] result = new byte[16];
        for (int i = 0; i < 4; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4 * i, 4), state[i]);
        return result;
    }

    private static byte[][] CreateInverseS()
    {
        byte[][] result = new byte[8][];
        for (int i = 0; i < 8; i++)
        {
            result[i] = new byte[16];
            for (byte j = 0; j < 16; j++) result[i][S[i][j]] = j;
        }
        return result;
    }
}
