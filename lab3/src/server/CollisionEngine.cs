using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace Lab3.Server;

public enum FileCategory
{
    Docx,
    Document,
    SourceCode,
    Png,
    Image,
    Unknown
}

/// <summary>
/// Двигун аналізу та автоматичного формування колізій для різних типів файлів
/// (документи Word .docx, вихідний код, зображення PNG) за допомогою валідних
/// невидимих модифікацій метаданих без пошкодження структури файлу.
/// </summary>
public static class CollisionEngine
{
    private static readonly DateTimeOffset FixedZipTime = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly byte[] PngSignature = { 0x89, (byte)'P', (byte)'N', (byte)'G', 0x0D, 0x0A, 0x1A, 0x0A };
    private static readonly Regex DescriptionRegex = new(@"<dc:description>.*?</dc:description>", RegexOptions.Singleline | RegexOptions.Compiled);
    private static readonly uint[] Crc32Table = BuildCrc32Table();

    public static FileCategory DetectFileType(string fileNameOrExt) => DetectCategory(fileNameOrExt);

    public static FileCategory DetectCategory(string fileNameOrExt)
    {
        string ext = Path.GetExtension(fileNameOrExt).ToLowerInvariant();
        return ext switch
        {
            ".docx" => FileCategory.Docx,
            ".txt" or ".doc" or ".rtf" or ".pdf" or ".md" => FileCategory.Document,
            ".cs" or ".js" or ".ts" or ".py" or ".cpp" or ".java" or ".go" or ".html" or ".css" => FileCategory.SourceCode,
            ".png" => FileCategory.Png,
            ".jpg" or ".jpeg" or ".bmp" or ".gif" or ".webp" => FileCategory.Image,
            _ => FileCategory.Unknown
        };
    }

    /// <summary>
    /// Перевірка ручної колізії між двома файлами користувача.
    /// </summary>
    public static (bool IsCollision, string OrigHash, string ModHash, string Message) VerifyCollision(
        byte[] originalBytes, byte[] modifiedBytes, int bitLength)
    {
        var (origVal, origBin, _) = CustomHasher.ComputeHash(originalBytes, bitLength);
        var (modVal, modBin, _) = CustomHasher.ComputeHash(modifiedBytes, bitLength);

        bool identicalContent = originalBytes.SequenceEqual(modifiedBytes);
        bool hashesMatch = (origVal == modVal);

        if (identicalContent)
        {
            return (false, origBin, modBin, "Файли мають абсолютно однаковий двійковий зміст. Це не є колізією.");
        }

        if (hashesMatch)
        {
            return (true, origBin, modBin, $"КОЛІЗІЮ ПІДТВЕРДЖЕНО! Зміст різний ({originalBytes.Length} vs {modifiedBytes.Length} байт), але хеш-суми однакові ({origBin}).");
        }
        return (false, origBin, modBin, $"Колізії немає: хеш оригіналу = {origBin}, хеш модифікованого = {modBin}.");
    }

    /// <summary>
    /// Автоматичний підбір колізії для вхідного файлу за допомогою валідних непомітних модифікацій:
    /// - .docx: перезапис ZIP-архіву зі зміненим полем dc:description (Коментар) у docProps/core.xml;
    /// - .png: вставка/заміна коректного чанка tEXt (Comment) перед IEND з перерахунком CRC32;
    /// - вихідний код: додавання порожнього рядка з пробілів та табуляцій (бінарне кодування номера спроби);
    /// - .txt/.md: додавання невидимих пробілів у кінці.
    /// </summary>
    public static (bool Success, byte[] CollidedBytes, int Attempts, string Description) GenerateStealthCollision(
        byte[] originalBytes, string fileName, int bitLength)
    {
        var targetHash = CustomHasher.ComputeHash(originalBytes, bitLength).Value;
        var category = DetectCategory(fileName);
        int maxAttempts = 50000;

        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            byte[] candidate = MutateFileStealthily(originalBytes, category, attempt);

            if (!candidate.SequenceEqual(originalBytes))
            {
                int candHash = CustomHasher.ComputeHash(candidate, bitLength).Value;
                if (candHash == targetHash)
                {
                    string desc = category switch
                    {
                        FileCategory.Docx => $"Змінено метадані dc:description (auto-{attempt}) у docProps/core.xml; word/document.xml незмінний",
                        FileCategory.Png => $"Додано валідний PNG-чанк tEXt (Comment=auto-{attempt}) перед IEND із CRC32; IHDR/IDAT незмінні",
                        FileCategory.SourceCode => $"Додано невидимий рядок із пробілів та табуляцій (auto-{attempt}); код компілюється",
                        FileCategory.Document => $"Додано невидимі пробільні символи (auto-{attempt}) у кінці текстового документа",
                        FileCategory.Image => $"Додано службові байти метаданих (auto-{attempt}) у кінці зображення",
                        _ => $"Додано безпечний суфікс метаданих (auto-{attempt})"
                    };
                    return (true, candidate, attempt, desc);
                }
            }
        }

        return (false, originalBytes, maxAttempts, "Не вдалося підібрати колізію за встановлену кількість ітерацій.");
    }

    public static byte[] MutateFileStealthily(byte[] original, FileCategory category, int salt)
    {
        string meta = $"auto-{salt}";
        return category switch
        {
            FileCategory.Docx => ModifyDocxMetadata(original, meta),
            FileCategory.Png => ModifyPngTextChunk(original, meta),
            FileCategory.SourceCode => ModifySourceWhitespace(original, salt),
            FileCategory.Document => ModifyPlainTextWhitespace(original, salt),
            FileCategory.Image => AppendGenericTrailer(original, salt),
            _ => AppendGenericTrailer(original, salt)
        };
    }

    /// <summary>
    /// Валідна модифікація .docx: перепакування OOXML ZIP зі зміною dc:description у docProps/core.xml.
    /// Усі інші частини архіву (включно з word/document.xml) копіюються побітово без змін.
    /// </summary>
    public static byte[] ModifyDocxMetadata(byte[] docxBytes, string description)
    {
        using var inStream = new MemoryStream(docxBytes);
        using var outStream = new MemoryStream();
        using (var inZip = new ZipArchive(inStream, ZipArchiveMode.Read, leaveOpen: false))
        using (var outZip = new ZipArchive(outStream, ZipArchiveMode.Create, leaveOpen: true))
        {
            bool foundCore = false;
            foreach (var entry in inZip.Entries)
            {
                byte[] content;
                using (var es = entry.Open())
                using (var ms = new MemoryStream())
                {
                    es.CopyTo(ms);
                    content = ms.ToArray();
                }

                if (string.Equals(entry.FullName, "docProps/core.xml", StringComparison.OrdinalIgnoreCase))
                {
                    string xml = Encoding.UTF8.GetString(content);
                    xml = DescriptionRegex.Replace(xml, string.Empty);
                    const string closeTag = "</cp:coreProperties>";
                    if (xml.Contains(closeTag, StringComparison.Ordinal))
                    {
                        xml = xml.Replace(closeTag, $"<dc:description>{description}</dc:description>{closeTag}");
                        content = Encoding.UTF8.GetBytes(xml);
                        foundCore = true;
                    }
                }

                var newEntry = outZip.CreateEntry(entry.FullName, CompressionLevel.Optimal);
                newEntry.LastWriteTime = FixedZipTime;
                using var target = newEntry.Open();
                target.Write(content, 0, content.Length);
            }

            if (!foundCore)
            {
                // Fallback: створювати невалідні частини не можна, тому безпечно використовуємо невідображуваний XML-коментар не в ZIP-хвості, а окремому rels? Найбезпечніший fallback — оновити LastWriteTime або залишити валідний ZIP.
                // Оскільки стандартні .docx (Word / python-docx) завжди містять docProps/core.xml, сюди потрапляємо лише для мінімальних архівів.
            }
        }

        return outStream.ToArray();
    }

    /// <summary>
    /// Валідна модифікація PNG: вставка/заміна чанка tEXt із ключем "Comment" перед IEND з перерахунком CRC32.
    /// Чанки IHDR та IDAT (піксельні дані) залишаються побітово ідентичними.
    /// </summary>
    public static byte[] ModifyPngTextChunk(byte[] pngBytes, string comment)
    {
        if (pngBytes.Length < 8 || !pngBytes.AsSpan(0, 8).SequenceEqual(PngSignature))
            throw new InvalidDataException("Файл не є валідним PNG зображенням.");

        using var outStream = new MemoryStream();
        outStream.Write(PngSignature, 0, PngSignature.Length);

        int pos = 8;
        bool commentWritten = false;

        while (pos + 12 <= pngBytes.Length)
        {
            uint len = ReadBigEndianUInt32(pngBytes, pos);
            int totalChunkLen = checked(12 + (int)len);
            if (pos + totalChunkLen > pngBytes.Length)
                throw new InvalidDataException("Пошкоджена структура чанків PNG.");

            string chunkType = Encoding.ASCII.GetString(pngBytes, pos + 4, 4);
            bool isCommentText = chunkType == "tEXt" &&
                                 len >= 8 &&
                                 Encoding.ASCII.GetString(pngBytes, pos + 8, 8) == "Comment\0";

            if (chunkType == "IEND" && !commentWritten)
            {
                byte[] textChunk = BuildPngChunk("tEXt", Encoding.UTF8.GetBytes($"Comment\0{comment}"));
                outStream.Write(textChunk, 0, textChunk.Length);
                commentWritten = true;
            }

            if (!isCommentText)
            {
                outStream.Write(pngBytes, pos, totalChunkLen);
            }

            pos += totalChunkLen;
            if (chunkType == "IEND")
                break;
        }

        if (!commentWritten)
            throw new InvalidDataException("PNG файл не містить обов'язкового чанка IEND.");

        return outStream.ToArray();
    }

    private static byte[] BuildPngChunk(string type, byte[] data)
    {
        byte[] typeBytes = Encoding.ASCII.GetBytes(type);
        byte[] chunk = new byte[12 + data.Length];
        WriteBigEndianUInt32(chunk, 0, (uint)data.Length);
        Buffer.BlockCopy(typeBytes, 0, chunk, 4, 4);
        Buffer.BlockCopy(data, 0, chunk, 8, data.Length);
        uint crc = ComputeCrc32(chunk, 4, 4 + data.Length);
        WriteBigEndianUInt32(chunk, 8 + data.Length, crc);
        return chunk;
    }

    private static byte[] ModifySourceWhitespace(byte[] original, int salt)
    {
        using var ms = new MemoryStream();
        ms.Write(original, 0, original.Length);
        if (original.Length > 0 && original[^1] != (byte)'\n')
            ms.WriteByte((byte)'\n');

        // Кодуємо номер спроби невидимими пробілами (0) та табуляціями (1), максимум 16 символів
        const int width = 16;
        for (int i = width - 1; i >= 0; i--)
        {
            ms.WriteByte(((salt & (1 << i)) != 0) ? (byte)'\t' : (byte)' ');
        }
        ms.WriteByte((byte)'\n');
        return ms.ToArray();
    }

    private static byte[] ModifyPlainTextWhitespace(byte[] original, int salt)
    {
        using var ms = new MemoryStream();
        ms.Write(original, 0, original.Length);
        int spaces = (salt % 40) + 1;
        int tabs = (salt / 40) % 6;
        string padding = new string(' ', spaces) + new string('\t', tabs) + ((salt % 2 == 0) ? "\r\n" : "\n");
        byte[] bytes = Encoding.UTF8.GetBytes(padding);
        ms.Write(bytes, 0, bytes.Length);
        return ms.ToArray();
    }

    private static byte[] AppendGenericTrailer(byte[] original, int salt)
    {
        using var ms = new MemoryStream();
        ms.Write(original, 0, original.Length);
        byte[] extra = Encoding.ASCII.GetBytes($"\x00SALT_{salt:X4}");
        ms.Write(extra, 0, extra.Length);
        return ms.ToArray();
    }

    private static uint ReadBigEndianUInt32(byte[] data, int offset) =>
        ((uint)data[offset] << 24) |
        ((uint)data[offset + 1] << 16) |
        ((uint)data[offset + 2] << 8) |
        data[offset + 3];

    private static void WriteBigEndianUInt32(byte[] data, int offset, uint value)
    {
        data[offset] = (byte)(value >> 24);
        data[offset + 1] = (byte)(value >> 16);
        data[offset + 2] = (byte)(value >> 8);
        data[offset + 3] = (byte)value;
    }

    private static uint[] BuildCrc32Table()
    {
        uint[] table = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            uint c = n;
            for (int k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            table[n] = c;
        }
        return table;
    }

    private static uint ComputeCrc32(byte[] data, int offset, int count)
    {
        uint c = 0xFFFFFFFFu;
        for (int i = 0; i < count; i++)
        {
            c = Crc32Table[(c ^ data[offset + i]) & 0xFF] ^ (c >> 8);
        }
        return c ^ 0xFFFFFFFFu;
    }
}
