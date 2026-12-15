using System.Text.Json;
using CryptoCoursework7.Core;
using Microsoft.AspNetCore.Http.Features;

namespace CryptoCoursework7.Server;

public static class Program
{
    public static Task Main(string[] args) => ServerApp.Build(args).RunAsync();
}

public static class ServerApp
{
    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        if (builder.Configuration["urls"] == null)
            builder.WebHost.UseUrls("http://127.0.0.1:5087");
        builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = null);
        string directory = Path.GetFullPath(builder.Configuration["Storage:Directory"]
            ?? Path.Combine(builder.Environment.ContentRootPath, "Data"));
        builder.Services.AddSingleton(new UserStore(directory));
        builder.Services.AddSingleton(new FileStore(directory));
        var app = builder.Build();
        app.Logger.LogInformation("Хранилище файлов: {Directory}", directory);

        app.Use(async (context, next) =>
        {
            try
            {
                if (context.Request.Path.StartsWithSegments("/api/auth")
                    && context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                    limit.MaxRequestBodySize = 8192;
                if (context.Request.Path.StartsWithSegments("/api/files")
                    || context.Request.Path == "/api/auth/logout")
                {
                    var users = context.RequestServices.GetRequiredService<UserStore>();
                    context.Items["session"] = users.Authorize(context.Request.Headers.Authorization.ToString());
                }
                await next(context);
            }
            catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested) { }
            catch (Exception error) when (!context.Response.HasStarted)
            {
                int status = error switch
                {
                    HttpProblem problem => problem.Status,
                    BadHttpRequestException bad => bad.StatusCode,
                    JsonException => 400,
                    _ => 500
                };
                string message = error is HttpProblem ? error.Message
                    : status < 500 ? "Некорректный запрос."
                    : "Не удалось выполнить операцию на сервере.";
                if (status >= 500) app.Logger.LogError(error, "Ошибка запроса");
                context.Response.StatusCode = status;
                await context.Response.WriteAsJsonAsync(new ApiError(message), context.RequestAborted);
            }
        });

        app.MapGet("/api/health", () => Results.Ok(new { status = "ok" }));
        app.MapPost("/api/auth/register", async (HttpContext http, UserStore users) =>
        {
            Credentials credentials = await ReadCredentials(http);
            await users.RegisterAsync(credentials, http.RequestAborted);
            return Results.Created("/api/auth/login", new { message = "Пользователь зарегистрирован." });
        });
        app.MapPost("/api/auth/login", async (HttpContext http, UserStore users) =>
            Results.Ok(await users.LoginAsync(await ReadCredentials(http), http.RequestAborted)));
        app.MapPost("/api/auth/logout", (HttpContext http, UserStore users) =>
        {
            users.Logout(http.Request.Headers.Authorization.ToString());
            return Results.NoContent();
        });
        app.MapGet("/api/files", async (HttpContext http, FileStore files) =>
            Results.Ok(await files.ListAsync(CurrentUser(http), http.RequestAborted)));
        app.MapPost("/api/files", async (HttpContext http, FileStore files) =>
        {
            string name = http.Request.Query["name"].ToString();
            StoredFile file = await files.AddAsync(CurrentUser(http), name, http.Request.Body, http.RequestAborted);
            return Results.Created("/api/files/" + file.Id, file);
        });
        app.MapGet("/api/files/{id:guid}", async (Guid id, HttpContext http, FileStore files) =>
            Results.Stream(await files.OpenAsync(CurrentUser(http), id, http.RequestAborted),
                "application/octet-stream", id.ToString("N") + ".c7f"));
        app.MapDelete("/api/files/{id:guid}", async (Guid id, HttpContext http, FileStore files) =>
        {
            await files.DeleteAsync(CurrentUser(http), id, http.RequestAborted);
            return Results.NoContent();
        });
        app.MapFallback(() => Results.Json(new ApiError("Команда не найдена."), statusCode: 404));
        return app;
    }

    private static Guid CurrentUser(HttpContext http) => ((Session)http.Items["session"]!).UserId;

    private static async Task<Credentials> ReadCredentials(HttpContext http)
    {
        if (!http.Request.HasJsonContentType()) throw new HttpProblem(415, "Ожидается JSON.");
        return await http.Request.ReadFromJsonAsync<Credentials>(http.RequestAborted)
            ?? throw new HttpProblem(400, "Не указаны логин и пароль.");
    }
}
