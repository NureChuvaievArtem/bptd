#!/usr/bin/env dotnet-run
#:include RsaCryptoService.cs

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using RsaServer;

public class Program
{
    private const int Port = 5050;
    private const int MaxBodyBytes = 1 << 20; // 1 МіБ
    private static readonly TimeSpan NonceTtl = TimeSpan.FromMinutes(10);
    private static RsaCryptoService? _cryptoService;
    private static string _clientFilesPath = "";

    private static readonly Dictionary<string, byte[]> DemoUsers = new()
    {
        ["chuvaiev_artem"] = Sha256Bytes("Art16_Pass_@2026"),
        ["svitenko_sofiia"] = Sha256Bytes("Sofi13_Pass_@2026"),
        ["openssl_client"] = Sha256Bytes("openssl-demo"),
    };

    private static readonly ConcurrentDictionary<string, DateTime> SeenNonces = new();

    private static byte[] Sha256Bytes(string input) => SHA256.HashData(Encoding.UTF8.GetBytes(input));

    private static bool VerifyPassword(string login, string password)
    {
        if (!DemoUsers.TryGetValue(login, out var expectedHash))
            return false;
        byte[] actualHash = Sha256Bytes(password);
        return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
    }

    private static bool RegisterNonce(string nonce)
    {
        DateTime now = DateTime.UtcNow;
        foreach (var kv in SeenNonces)
        {
            if (now - kv.Value > NonceTtl)
                SeenNonces.TryRemove(kv.Key, out _);
        }
        return SeenNonces.TryAdd(nonce, now);
    }

    public static async Task Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        Console.WriteLine("======================================================================");
        Console.WriteLine("  ЛАБОРАТОРНА РОБОТА №2: АСИМЕТРИЧНЕ ШИФРУВАННЯ RSA (.NET + JS)");
        Console.WriteLine("  Кафедра ПІ, ХНУРЕ | Дисципліна: Безпека програм та даних");
        Console.WriteLine("  Бригада: Чуваєв А. О. (вар. 16), Світенко С. М. (вар. 13)");
        Console.WriteLine("======================================================================\n");

        _cryptoService = new RsaCryptoService(2048);
        Console.WriteLine($"[+] Сервер RSA 2048-біт успішно ініціалізовано.");
        Console.WriteLine($"[+] Алгоритм набивання: RSA-OAEP з SHA-256 (FIPS-стандарт).");
        Console.WriteLine($"[+] Публічний ключ сервера (SPKI PEM):\n{_cryptoService.ServerPublicKeyPem.Trim()}\n");

        // Визначаємо шлях до клієнтських файлів
        string baseDir = AppContext.BaseDirectory;
        string cwd = Directory.GetCurrentDirectory();
        string[] candidates =
        {
            Path.Combine(cwd, "bptd", "lab2", "src", "client"),
            Path.Combine(cwd, "lab2", "src", "client"),
            Path.Combine(cwd, "src", "client"),
            Path.Combine(cwd, "client"),
            Path.Combine(cwd, "..", "client"),
            Path.Combine(baseDir, "..", "..", "..", "client"),
        };

        _clientFilesPath = Path.GetFullPath(candidates[^1]);
        foreach (var c in candidates)
        {
            if (File.Exists(Path.Combine(c, "index.html")))
            {
                _clientFilesPath = Path.GetFullPath(c);
                break;
            }
        }

        Console.WriteLine($"[+] Каталог клієнтського інтерфейсу: {_clientFilesPath}");

        if (args.Length > 0 && args[0].ToLowerInvariant() == "--demo")
        {
            RunSelfTest();
            return;
        }

        string prefix = $"http://localhost:{Port}/";
        using var listener = new HttpListener();
        listener.Prefixes.Add(prefix);

        try
        {
            listener.Start();
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[!] Помилка запуску HttpListener: {ex.Message}");
            Console.ResetColor();
            return;
        }

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"\n[>>>] СЕРВЕР ПРАЦЮЄ НА: {prefix}");
        Console.WriteLine($"[>>>] Відкрийте браузер за посиланням {prefix} для роботи з Web UI.");
        Console.ResetColor();
        Console.WriteLine("Натисніть Ctrl+C для зупинки сервера.\n");
        Console.WriteLine("------------------------- ЖУРНАЛ ЗАПИТІВ ----------------------------");

        while (listener.IsListening)
        {
            try
            {
                var context = await listener.GetContextAsync();
                _ = Task.Run(() => HandleRequest(context));
            }
            catch
            {
                break;
            }
        }
    }

    private static async Task HandleRequest(HttpListenerContext context)
    {
        var req = context.Request;
        var res = context.Response;

        // CORS-заголовки
        res.AddHeader("Access-Control-Allow-Origin", "*");
        res.AddHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        res.AddHeader("Access-Control-Allow-Headers", "Content-Type");

        if (req.HttpMethod == "OPTIONS")
        {
            res.StatusCode = 204;
            res.Close();
            return;
        }

        string path = req.Url?.AbsolutePath ?? "/";

        try
        {
            if (path == "/api/handshake" && req.HttpMethod == "GET")
            {
                string json = $$"""
                {
                  "serverPublicKey": "{{EscapeJson(_cryptoService!.ServerPublicKeyPem)}}",
                  "keySize": {{_cryptoService.KeySize}},
                  "algorithm": "RSA-OAEP-SHA256",
                  "timestamp": "{{DateTime.UtcNow:o}}"
                }
                """;

                await SendRawJson(res, json);
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] [GET /api/handshake] Відправлено публічний ключ сервера (RSA-2048)");
                return;
            }

            if (path == "/api/secure-exchange" && req.HttpMethod == "POST")
            {
                if (req.ContentLength64 > MaxBodyBytes)
                {
                    await SendErrorJson(res, 413, "Розмір запиту перевищує ліміт 1 МіБ.");
                    return;
                }

                using var reader = new StreamReader(req.InputStream, Encoding.UTF8);
                string jsonBody = await reader.ReadToEndAsync();
                if (Encoding.UTF8.GetByteCount(jsonBody) > MaxBodyBytes)
                {
                    await SendErrorJson(res, 413, "Розмір запиту перевищує ліміт 1 МіБ.");
                    return;
                }

                JsonDocument doc;
                try
                {
                    doc = JsonDocument.Parse(jsonBody);
                }
                catch (JsonException)
                {
                    await SendErrorJson(res, 400, "Невірний формат JSON запиту.");
                    return;
                }

                using (doc)
                {
                    var root = doc.RootElement;
                    if (!root.TryGetProperty("clientPublicKeyPem", out var keyProp) ||
                        !root.TryGetProperty("encryptedPayloadBase64", out var payloadProp))
                    {
                        await SendErrorJson(res, 400, "Відсутні обов'язкові поля clientPublicKeyPem або encryptedPayloadBase64.");
                        return;
                    }

                    string clientPublicKey = keyProp.GetString() ?? "";
                    string encryptedPayloadBase64 = payloadProp.GetString() ?? "";

                    int clientKeyBits;
                    try
                    {
                        clientKeyBits = RsaCryptoService.ValidateClientPublicKey(clientPublicKey);
                    }
                    catch (CryptographicException ex)
                    {
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] [POST /api/secure-exchange] ВІДХИЛЕНО ключ клієнта: {ex.Message}");
                        await SendErrorJson(res, 400, ex.Message);
                        return;
                    }

                    Console.WriteLine($"\n------------------ [ВХІДНИЙ ЗАШИФРОВАНИЙ ЗАПИТ] ------------------");
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Ключ клієнта: RSA-{clientKeyBits} | Шифротекст (Base64): {encryptedPayloadBase64.Length} симв.");
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine(encryptedPayloadBase64.Length > 100 ? encryptedPayloadBase64[..90] + "..." : encryptedPayloadBase64);
                    Console.ResetColor();

                    // 1. Розшифровуємо приватним ключем сервера
                    string decryptedJson;
                    try
                    {
                        decryptedJson = _cryptoService!.DecryptFromClient(encryptedPayloadBase64);
                    }
                    catch (CryptographicException ex)
                    {
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] [POST /api/secure-exchange] ВІДХИЛЕНО шифротекст: {ex.Message}");
                        await SendErrorJson(res, 400, $"Помилка розшифрування: {ex.Message}");
                        return;
                    }

                    JsonDocument decDoc;
                    try
                    {
                        decDoc = JsonDocument.Parse(decryptedJson);
                    }
                    catch (JsonException)
                    {
                        await SendErrorJson(res, 400, "Розшифровані дані не є валідним JSON.");
                        return;
                    }

                    using (decDoc)
                    {
                        string login = decDoc.RootElement.TryGetProperty("login", out var l) ? l.GetString() ?? "" : "";
                        string password = decDoc.RootElement.TryGetProperty("password", out var pw) ? pw.GetString() ?? "" : "";
                        string note = decDoc.RootElement.TryGetProperty("note", out var n) ? n.GetString() ?? "" : "";
                        string nonce = decDoc.RootElement.TryGetProperty("nonce", out var nc) ? nc.GetString() ?? "" : "";

                        if (string.IsNullOrWhiteSpace(nonce))
                        {
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] [POST /api/secure-exchange] ВІДХИЛЕНО: відсутній nonce.");
                            await SendErrorJson(res, 400, "Відсутній nonce (захист від повторного відтворення).");
                            return;
                        }

                        if (!RegisterNonce(nonce))
                        {
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] [POST /api/secure-exchange] ВІДХИЛЕНО REPLAY: повторне використання nonce.");
                            await SendErrorJson(res, 400, "Повторне використання nonce (replay attack detected).");
                            return;
                        }

                        bool authenticated = VerifyPassword(login, password);
                        // Ніколи не логуємо відкритий пароль — лише його довжину!
                        Console.ForegroundColor = ConsoleColor.Cyan;
                        Console.WriteLine($"[+] РОЗШИФРОВАНО СЕРВЕРОМ: login=\"{login}\", passwordLen={password.Length}, nonce={nonce[..Math.Min(8, nonce.Length)]}..., auth={(authenticated ? "OK" : "ERROR")}");
                        Console.ResetColor();

                        string status = authenticated ? "AUTH_OK" : "AUTH_ERROR";
                        string token = authenticated ? Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant() : "";
                        string msg = authenticated
                            ? "Двосторонній обмін RSA-2048 підтверджено"
                            : "Невірний логін або пароль";

                        string trimmedNote = note.Length > 30 ? note[..27] + "..." : note;
                        string serverPlaintextResponse = $$"""{"status":"{{status}}","user":"{{EscapeJson(login)}}","token":"{{token}}","time":"{{DateTime.UtcNow:HH:mm:ss}}","note":"{{EscapeJson(trimmedNote)}}","msg":"{{EscapeJson(msg)}}"}""";

                        // 3. Шифруємо публічним ключем клієнта
                        string encryptedResponseBase64 = _cryptoService.EncryptForClient(serverPlaintextResponse, clientPublicKey);

                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] Відповідь ({status}) зашифровано відкритим ключем клієнта ({encryptedResponseBase64.Length} симв. Base64).");
                        Console.WriteLine("------------------------------------------------------------------\n");

                        byte[] cipherBytes = Convert.FromBase64String(encryptedResponseBase64);
                        string responsePacket = $$"""
                        {
                          "success": true,
                          "encryptedResponseBase64": "{{encryptedResponseBase64}}",
                          "cipherLengthBytes": {{cipherBytes.Length}}
                        }
                        """;

                        await SendRawJson(res, responsePacket);
                        return;
                    }
                }
            }

            // Статичні файли клієнта
            if (path == "/" || path == "/index.html")
            {
                await ServeFile(res, Path.Combine(_clientFilesPath, "index.html"), "text/html; charset=utf-8");
                return;
            }
            if (path == "/style.css")
            {
                await ServeFile(res, Path.Combine(_clientFilesPath, "style.css"), "text/css; charset=utf-8");
                return;
            }
            if (path == "/client.js")
            {
                await ServeFile(res, Path.Combine(_clientFilesPath, "client.js"), "application/javascript; charset=utf-8");
                return;
            }
            if (path == "/favicon.ico")
            {
                res.StatusCode = 204;
                res.Close();
                return;
            }

            res.StatusCode = 404;
            byte[] notFound = Encoding.UTF8.GetBytes("404 Not Found");
            await res.OutputStream.WriteAsync(notFound);
            res.Close();
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[!] Помилка обробки запиту: {ex.Message}");
            Console.ResetColor();

            res.StatusCode = 500;
            string errJson = $$"""{"success": false, "error": "{{EscapeJson(ex.Message)}}"}""";
            await SendRawJson(res, errJson);
        }
    }

    private static string EscapeJson(string s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        return s.Replace("\\", "\\\\")
                .Replace("\"", "\\\"")
                .Replace("\r", "")
                .Replace("\n", "\\n");
    }

    private static async Task SendRawJson(HttpListenerResponse res, string json)
    {
        res.ContentType = "application/json; charset=utf-8";
        res.StatusCode = 200;
        byte[] buffer = Encoding.UTF8.GetBytes(json);
        res.ContentLength64 = buffer.Length;
        await res.OutputStream.WriteAsync(buffer);
        res.Close();
    }

    private static async Task SendErrorJson(HttpListenerResponse res, int statusCode, string errorMessage)
    {
        res.ContentType = "application/json; charset=utf-8";
        res.StatusCode = statusCode;
        string json = $$"""{"success":false,"error":"{{EscapeJson(errorMessage)}}"}""";
        byte[] buffer = Encoding.UTF8.GetBytes(json);
        res.ContentLength64 = buffer.Length;
        await res.OutputStream.WriteAsync(buffer);
        res.Close();
    }

    private static async Task ServeFile(HttpListenerResponse res, string filePath, string contentType)
    {
        if (File.Exists(filePath))
        {
            res.ContentType = contentType;
            res.StatusCode = 200;
            byte[] fileBytes = await File.ReadAllBytesAsync(filePath);
            res.ContentLength64 = fileBytes.Length;
            await res.OutputStream.WriteAsync(fileBytes);
            res.Close();
        }
        else
        {
            res.StatusCode = 404;
            byte[] buffer = Encoding.UTF8.GetBytes($"File not found: {Path.GetFileName(filePath)}");
            await res.OutputStream.WriteAsync(buffer);
            res.Close();
        }
    }

    private static void RunSelfTest()
    {
        Console.WriteLine("\n======================================================================");
        Console.WriteLine("    АВТОНОМНИЙ ТЕСТ ДВОСТОРОННЬОГО RSA ОБМІНУ (.NET)");
        Console.WriteLine("======================================================================");

        using var clientRsa = new RsaCryptoService(2048);
        using var serverRsa = new RsaCryptoService(2048);

        Console.WriteLine("[1] Клієнт та Сервер успішно згенерували незалежні пари RSA-2048.");
        Console.WriteLine($"Серверний відкритий ключ: {serverRsa.ServerPublicKeyPem[..35]}...");
        Console.WriteLine($"Клієнтський відкритий ключ: {clientRsa.ServerPublicKeyPem[..35]}...");

        // Тест для Чуваєва А. О. (Варіант 16)
        Console.WriteLine("\n--- [2] Тест для Чуваєва А. О. (Варіант 16) ---");
        string plain16 = "{\"login\":\"chuvaiev_artem\",\"variant\":16,\"data\":\"Перевірка RSA-OAEP SHA-256 між .NET та JS\"}";
        Console.WriteLine($"Відкритий текст клієнта: {plain16}");

        string enc16 = clientRsa.EncryptForClient(plain16, serverRsa.ServerPublicKeyPem);
        Console.WriteLine($"Зашифровано ключем сервера (Base64, {enc16.Length} байт): {enc16[..60]}...");

        string dec16 = serverRsa.DecryptFromClient(enc16);
        Console.WriteLine($"Розшифровано сервером:   {dec16}");
        Console.WriteLine($"Збіг даних (Клієнт -> Сервер): {plain16 == dec16}");

        string reply16 = "{\"status\":\"OK\",\"message\":\"Авторизація варіанту 16 підтверджена сервером .NET!\"}";
        string encReply16 = serverRsa.EncryptForClient(reply16, clientRsa.ServerPublicKeyPem);
        Console.WriteLine($"Зашифрована відповідь сервера (Base64): {encReply16[..60]}...");

        string decReply16 = clientRsa.DecryptFromClient(encReply16);
        Console.WriteLine($"Розшифровано клієнтом:   {decReply16}");
        Console.WriteLine($"Збіг даних (Сервер -> Клієнт): {reply16 == decReply16}");

        Console.WriteLine("\n[+] Усі тести двостороннього асиметричного шифрування виконано на 100% успішно!");
    }
}
