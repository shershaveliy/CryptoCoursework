using System.Buffers.Binary;
using System.Numerics;

namespace CryptoCoursework7.Core;

public sealed class Camellia : ISymmetricCipher
{
    public int BlockSize => 16;
    private ulong[] roundKeys = [];
    private ulong[] layerKeys = [];
    private ulong[] whiteningKeys = [];

    private static readonly byte[] S1 =
    [
        112,130,44,236,179,39,192,229,228,133,87,53,234,12,174,65,
        35,239,107,147,69,25,165,33,237,14,79,78,29,101,146,189,
        134,184,175,143,124,235,31,206,62,48,220,95,94,197,11,26,
        166,225,57,202,213,71,93,61,217,1,90,214,81,86,108,77,
        139,13,154,102,251,204,176,45,116,18,43,32,240,177,132,153,
        223,76,203,194,52,126,118,5,109,183,169,49,209,23,4,215,
        20,88,58,97,222,27,17,28,50,15,156,22,83,24,242,34,
        254,68,207,178,195,181,122,145,36,8,232,168,96,252,105,80,
        170,208,160,125,161,137,98,151,84,91,30,149,224,255,100,210,
        16,196,0,72,163,247,117,219,138,3,230,218,9,63,221,148,
        135,92,131,2,205,74,144,51,115,103,246,243,157,127,191,226,
        82,155,216,38,200,55,198,59,129,150,111,75,19,190,99,46,
        233,121,167,140,159,110,188,142,41,245,249,182,47,253,180,89,
        120,152,6,106,231,70,113,186,212,37,171,66,136,162,141,250,
        114,7,185,85,248,238,172,10,54,73,42,104,60,56,241,164,
        64,40,211,123,187,201,67,193,21,227,173,244,119,199,128,158
    ];

    public void SetKey(byte[] key)
    {
        CipherFactory.ValidateKey(key);
        UInt128 kl = Join(Read(key, 0), Read(key, 8));
        UInt128 kr = key.Length switch
        {
            16 => 0,
            24 => Join(Read(key, 16), ~Read(key, 16)),
            _ => Join(Read(key, 16), Read(key, 24))
        };
        ulong d1 = High(kl ^ kr);
        ulong d2 = Low(kl ^ kr);
        d2 ^= F(d1, 0xA09E667F3BCC908B);
        d1 ^= F(d2, 0xB67AE8584CAA73B2);
        d1 ^= High(kl);
        d2 ^= Low(kl);
        d2 ^= F(d1, 0xC6EF372FE94F82BE);
        d1 ^= F(d2, 0x54FF53A5F1D36F1C);
        UInt128 ka = Join(d1, d2);
        d1 = High(ka ^ kr);
        d2 = Low(ka ^ kr);
        d2 ^= F(d1, 0x10E527FADE682D1D);
        d1 ^= F(d2, 0xB05688C2B3E6C1FD);
        UInt128 kb = Join(d1, d2);

        if (key.Length == 16)
        {
            roundKeys =
            [
                High(ka), Low(ka), High(Rotate(kl,15)), Low(Rotate(kl,15)),
                High(Rotate(ka,15)), Low(Rotate(ka,15)),
                High(Rotate(kl,45)), Low(Rotate(kl,45)),
                High(Rotate(ka,45)), Low(Rotate(kl,60)),
                High(Rotate(ka,60)), Low(Rotate(ka,60)),
                High(Rotate(kl,94)), Low(Rotate(kl,94)),
                High(Rotate(ka,94)), Low(Rotate(ka,94)),
                High(Rotate(kl,111)), Low(Rotate(kl,111))
            ];
            layerKeys = [High(Rotate(ka,30)), Low(Rotate(ka,30)),
                         High(Rotate(kl,77)), Low(Rotate(kl,77))];
            whiteningKeys = [High(kl), Low(kl), High(Rotate(ka,111)), Low(Rotate(ka,111))];
        }
        else
        {
            roundKeys =
            [
                High(kb), Low(kb), High(Rotate(kr,15)), Low(Rotate(kr,15)),
                High(Rotate(ka,15)), Low(Rotate(ka,15)),
                High(Rotate(kb,30)), Low(Rotate(kb,30)),
                High(Rotate(kl,45)), Low(Rotate(kl,45)),
                High(Rotate(ka,45)), Low(Rotate(ka,45)),
                High(Rotate(kr,60)), Low(Rotate(kr,60)),
                High(Rotate(kb,60)), Low(Rotate(kb,60)),
                High(Rotate(kl,77)), Low(Rotate(kl,77)),
                High(Rotate(kr,94)), Low(Rotate(kr,94)),
                High(Rotate(ka,94)), Low(Rotate(ka,94)),
                High(Rotate(kl,111)), Low(Rotate(kl,111))
            ];
            layerKeys = [High(Rotate(kr,30)), Low(Rotate(kr,30)),
                         High(Rotate(kl,60)), Low(Rotate(kl,60)),
                         High(Rotate(ka,77)), Low(Rotate(ka,77))];
            whiteningKeys = [High(kl), Low(kl), High(Rotate(kb,111)), Low(Rotate(kb,111))];
        }
    }

    public byte[] Encrypt(byte[] block)
    {
        ValidateBlock(block);
        ulong left = Read(block, 0) ^ whiteningKeys[0];
        ulong right = Read(block, 8) ^ whiteningKeys[1];
        for (int i = 0; i < roundKeys.Length; i++)
        {
            if (i % 2 == 0) right ^= F(left, roundKeys[i]);
            else left ^= F(right, roundKeys[i]);
            if ((i + 1) % 6 == 0 && i + 1 < roundKeys.Length)
            {
                int j = (i + 1) / 6 * 2 - 2;
                left = FL(left, layerKeys[j]);
                right = InverseFL(right, layerKeys[j + 1]);
            }
        }
        return Bytes(right ^ whiteningKeys[2], left ^ whiteningKeys[3]);
    }

    public byte[] Decrypt(byte[] block)
    {
        ValidateBlock(block);
        ulong right = Read(block, 0) ^ whiteningKeys[2];
        ulong left = Read(block, 8) ^ whiteningKeys[3];
        for (int i = roundKeys.Length - 1; i >= 0; i--)
        {
            if ((i + 1) % 6 == 0 && i + 1 < roundKeys.Length)
            {
                int j = (i + 1) / 6 * 2 - 2;
                left = InverseFL(left, layerKeys[j]);
                right = FL(right, layerKeys[j + 1]);
            }
            if (i % 2 == 0) right ^= F(left, roundKeys[i]);
            else left ^= F(right, roundKeys[i]);
        }
        return Bytes(left ^ whiteningKeys[0], right ^ whiteningKeys[1]);
    }

    private static ulong F(ulong value, ulong key)
    {
        ulong x = value ^ key;
        byte a = S1[(byte)(x >> 56)];
        byte b = RotateByte(S1[(byte)(x >> 48)], 1);
        byte c = RotateByte(S1[(byte)(x >> 40)], 7);
        byte d = S1[RotateByte((byte)(x >> 32), 1)];
        byte e = RotateByte(S1[(byte)(x >> 24)], 1);
        byte f = RotateByte(S1[(byte)(x >> 16)], 7);
        byte g = S1[RotateByte((byte)(x >> 8), 1)];
        byte h = S1[(byte)x];
        return ((ulong)(a ^ c ^ d ^ f ^ g ^ h) << 56)
             | ((ulong)(a ^ b ^ d ^ e ^ g ^ h) << 48)
             | ((ulong)(a ^ b ^ c ^ e ^ f ^ h) << 40)
             | ((ulong)(b ^ c ^ d ^ e ^ f ^ g) << 32)
             | ((ulong)(a ^ b ^ f ^ g ^ h) << 24)
             | ((ulong)(b ^ c ^ e ^ g ^ h) << 16)
             | ((ulong)(c ^ d ^ e ^ f ^ h) << 8)
             | (uint)(a ^ d ^ e ^ f ^ g);
    }

    private static ulong FL(ulong value, ulong key)
    {
        uint left = (uint)(value >> 32);
        uint right = (uint)value;
        right ^= BitOperations.RotateLeft(left & (uint)(key >> 32), 1);
        left ^= right | (uint)key;
        return ((ulong)left << 32) | right;
    }

    private static ulong InverseFL(ulong value, ulong key)
    {
        uint left = (uint)(value >> 32);
        uint right = (uint)value;
        left ^= right | (uint)key;
        right ^= BitOperations.RotateLeft(left & (uint)(key >> 32), 1);
        return ((ulong)left << 32) | right;
    }

    private void ValidateBlock(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        if (roundKeys.Length == 0) throw new InvalidOperationException("Сначала установите ключ.");
        if (block.Length != BlockSize) throw new ArgumentException("Блок должен содержать 16 байтов.");
    }

    private static UInt128 Join(ulong left, ulong right) => ((UInt128)left << 64) | right;
    private static ulong High(UInt128 value) => (ulong)(value >> 64);
    private static ulong Low(UInt128 value) => (ulong)value;
    private static UInt128 Rotate(UInt128 value, int count) => (value << count) | (value >> (128 - count));
    private static byte RotateByte(byte value, int count) => (byte)((value << count) | (value >> (8 - count)));
    private static ulong Read(byte[] data, int offset) => BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(offset, 8));

    private static byte[] Bytes(ulong left, ulong right)
    {
        byte[] result = new byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(result, left);
        BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(8), right);
        return result;
    }
}
