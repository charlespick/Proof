using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Proof.Notes;
using Proof.Refresher;
using Proof.Refresher.Metadata;

if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("proof-refresher runs on Hyper-V hosts (Windows) only.");
    return 1;
}

try
{
    return args switch
    {
        [] or ["run", ..] => Commands.Run(args.Skip(1).ToArray()),
        ["key", "create", .. var rest] => Commands.KeyCreate(rest),
        ["key", "show"] => Commands.KeyShow(),
        ["once", .. var rest] => await Commands.OnceAsync(rest),
        ["metadata", "serve", .. var rest] => Commands.MetadataServe(rest),
        ["metadata", "show", "--vm", var vm] => await Commands.MetadataShowAsync(vm),
        ["metadata", "finish", "--vm", var vm, "--result", var result] => await Commands.MetadataFinishAsync(vm, result),
        ["metadata", "new-instance-id", "--vm", var vm] => await Commands.MetadataNewInstanceIdAsync(vm),
        ["service", "grant"] => Commands.ServiceGrant(),
        ["service", "revoke"] => Commands.ServiceRevoke(),
        ["--version"] => Commands.Version(),
        _ => Commands.Usage(),
    };
}
catch (Exception ex) when (ex is OptionsValidationException or InvalidOperationException or CryptographicException or IdentityNotMappedException or UnauthorizedAccessException)
{
    // Settings, key and account problems: say what is wrong without a stack trace.
    Console.Error.WriteLine($"proof-refresher: {ex.Message}");
    return 1;
}

[SupportedOSPlatform("windows")]
internal static class Commands
{
    private const string Help = """
        proof-refresher                      Run the refresher (as a Windows service or in the console).
        proof-refresher key create [--grant <account>]...
                                             Create the host key (non-exportable, CNG software provider) and print
                                             its allowlist entry. --grant lets a service account sign with it,
                                             for example --grant "NT SERVICE\proof-refresher".
        proof-refresher key show             Print the host key's allowlist entry and who may use it.
        proof-refresher once [--vm <name or id>]
                                             Give every running VM (or one VM) the token its identity block calls
                                             for now, removing the token of a VM with none, and report.
        proof-refresher metadata serve       Serve instance metadata to this host's VMs (as the proof-metadata-host
                                             Windows service or in the console). It does not use the host key.
        proof-refresher metadata show --vm <name or id>
                                             Check a VM's block and show its identity and what it would serve,
                                             without printing sensitive values.
        proof-refresher metadata finish --vm <name or id> --result <complete|failed>
                                             Do what a VM reporting that it finished provisioning does: record the
                                             status and clear the sensitive values.
        proof-refresher metadata new-instance-id --vm <name or id>
                                             Give a VM that is off a new BIOS GUID, and so a new instance ID.
        proof-refresher service grant        Run the installed services, proof-refresher and proof-metadata-host, as
                                             their virtual accounts, and give those accounts what they need:
                                             Hyper-V Administrators, the event log source and, for proof-refresher
                                             alone, read on the host key. Also register the instance metadata socket
                                             with Hyper-V. The MSI runs it; run it again after creating a new host key.
        proof-refresher service revoke       Take the accounts out of Hyper-V Administrators, and unregister the socket.
        proof-refresher --version            Print the version.

        Settings come from appsettings.json next to the executable, then %ProgramData%\Proof\refresher.json,
        then environment variables (Proof__IssuerUrl, Proof__HostId, Proof__HostKeyName, Proof__ScanInterval,
        Proof__MetadataEnabled, Proof__UnsetMetadataHandler).
        """;

    public static int Usage()
    {
        Console.Error.WriteLine(Help);
        return 2;
    }

    public static int Version()
    {
        Console.WriteLine(typeof(Commands).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);
        return 0;
    }

    public static int Run(string[] args)
    {
        var builder = CreateBuilder(args);
        builder.Services.AddWindowsService(options => options.ServiceName = ServiceAccess.ServiceName);
        builder.Services.AddHostedService<Worker>();

        using var host = builder.Build();
        return RunHost(host, services => services.GetRequiredService<HostTokenSigner>());
    }

    /// <summary>The guest-facing service. It is apart from <see cref="Run"/> so that what guests reach cannot use the host key.</summary>
    public static int MetadataServe(string[] args)
    {
        var builder = CreateBuilder(args);
        builder.Services.AddWindowsService(options => options.ServiceName = ServiceAccess.MetadataServiceName);
        builder.Services.AddSingleton<MetadataRequestHandler>();
        builder.Services.AddHostedService<MetadataServer>();

        using var host = builder.Build();
        return RunHost(host, _ => { });
    }

    private static int RunHost(IHost host, Action<IServiceProvider> verify)
    {
        // Fail at startup, not on the first pass, if the settings or the host key are wrong. Log it too, because a
        // service has no console: under the service host the logger writes to the Application event log.
        try
        {
            VerifyMachineSettings();
            verify(host.Services);
        }
        catch (Exception ex)
        {
            host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Proof.Refresher").LogCritical("Cannot start: {Error}", ex.Message);
            throw;
        }

        host.Run();
        return 0;
    }

    public static int KeyCreate(string[] args)
    {
        var grants = new List<NTAccount>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--grant" && i + 1 < args.Length)
            {
                grants.Add(new NTAccount(args[++i]));
            }
            else
            {
                return Usage();
            }
        }

        var options = LoadOptions();
        if (HostKeyStore.Exists(options.HostKeyName))
        {
            Console.Error.WriteLine($"Host key '{options.HostKeyName}' already exists. To rotate, set Proof:HostKeyName to a new name first.");
            return 1;
        }

        using var key = HostKeyStore.Create(options.HostKeyName, grants);
        Console.Error.WriteLine($"Created host key '{options.HostKeyName}' (machine key, {HostKeyStore.Provider.Provider}, not exportable).");
        PrintEntry(options, key);
        return 0;
    }

    public static int KeyShow()
    {
        var options = LoadOptions();
        if (!HostKeyStore.Exists(options.HostKeyName))
        {
            Console.Error.WriteLine($"Host key '{options.HostKeyName}' does not exist. Create it with: proof-refresher key create");
            return 1;
        }

        using var key = HostKeyStore.Open(options.HostKeyName);
        Console.Error.WriteLine($"Host key '{options.HostKeyName}' ({HostKeyStore.Provider.Provider}). Access:");
        foreach (var line in HostKeyStore.DescribeAccess(options.HostKeyName))
        {
            Console.Error.WriteLine($"  {line}");
        }

        PrintEntry(options, key);
        return 0;
    }

    public static int ServiceGrant()
    {
        foreach (var service in ServiceAccess.ServiceNames)
        {
            var serviceAccount = ServiceAccess.AccountOf(service).Value;
            var serviceSid = ServiceAccess.AccountSid(service);
            ServiceAccess.RunAsVirtualAccount(service);
            Console.Error.WriteLine($"The {service} service runs as {serviceAccount}.");
            Console.Error.WriteLine(ServiceAccess.AddToHyperVAdministrators(serviceSid)
                ? $"Added {serviceAccount} to Hyper-V Administrators."
                : $"{serviceAccount} is already in Hyper-V Administrators.");
        }

        Console.Error.WriteLine(ServiceAccess.EnsureEventSource()
            ? $"Registered the event log source '{ServiceAccess.ServiceName}'."
            : $"The event log source '{ServiceAccess.ServiceName}' is already registered.");
        Console.Error.WriteLine(ServiceAccess.RegisterMetadataSocket()
            ? $"Registered the instance metadata socket {Proof.Shared.MetadataService.ServiceId} with Hyper-V."
            : $"The instance metadata socket {Proof.Shared.MetadataService.ServiceId} is already registered.");

        // The key last, and not an error when it cannot be granted: the service then refuses to start, and says why
        // in the event log, which the source registered above makes possible.
        RefresherOptions options;
        try
        {
            options = LoadOptions();
        }
        catch (Exception ex) when (ex is OptionsValidationException or InvalidDataException or FormatException or InvalidOperationException)
        {
            Console.Error.WriteLine($"Settings could not be read, so no host key was granted: {ex.Message}");
            return 0;
        }

        if (!HostKeyStore.Exists(options.HostKeyName))
        {
            Console.Error.WriteLine($"Host key '{options.HostKeyName}' does not exist, so it was not granted. Create it, then run: proof-refresher service grant");
            return 0;
        }

        var account = ServiceAccess.AccountOf(ServiceAccess.ServiceName).Value;
        Console.Error.WriteLine(HostKeyStore.GrantRead(options.HostKeyName, ServiceAccess.AccountSid(ServiceAccess.ServiceName))
            ? $"Granted {account} read on host key '{options.HostKeyName}'."
            : $"{account} can already use host key '{options.HostKeyName}'.");
        return 0;
    }

    public static int ServiceRevoke()
    {
        foreach (var service in ServiceAccess.ServiceNames)
        {
            var account = ServiceAccess.AccountOf(service).Value;
            Console.Error.WriteLine(ServiceAccess.RemoveFromHyperVAdministrators(ServiceAccess.AccountSid(service))
                ? $"Removed {account} from Hyper-V Administrators."
                : $"{account} was not in Hyper-V Administrators.");
        }

        Console.Error.WriteLine(ServiceAccess.UnregisterMetadataSocket()
            ? "Unregistered the instance metadata socket."
            : "The instance metadata socket was not registered.");
        return 0;
    }

    public static async Task<int> MetadataShowAsync(string nameOrId)
    {
        var vms = new WmiHyperVHost();
        if (await FindVmAsync(vms, nameOrId) is not { } vm)
        {
            return 1;
        }

        Console.WriteLine($"VM           {vm.Id}  {vm.Name}");
        Console.WriteLine($"Instance ID  {MetadataRequestHandler.InstanceIdFor(vm.BiosGuid)}");
        try
        {
            if (VmMetadataBlock.Find(vm.Notes) is not { } block)
            {
                Console.WriteLine("Identity     none: no host token");
                Console.WriteLine(LoadOptions().UnsetMetadataHandler == UnsetMetadataHandlers.NotFound
                    ? "No metadata block, and Proof:UnsetMetadataHandler is 404: it gets 404."
                    : "No metadata block: it gets its instance ID (uuid) and hostname only.");
                return 0;
            }

            Console.WriteLine(block.Identity is { } identity
                ? $"Identity     {Proof.Shared.ProofSubjects.For(identity, vm.Id.ToString("D"))}, tags [{string.Join(", ", identity.SecurityTags)}]"
                : "Identity     none: no host token");
            Console.WriteLine($"Provisioning {block.Provisioning}");
            Console.WriteLine($"Sensitive    {block.SensitiveCount} values not yet cleared");
            var response = block.ToResponse(MetadataRequestHandler.InstanceIdFor(vm.BiosGuid), MetadataRequestHandler.HostnameFrom(vm.Name));
            Console.WriteLine($"Serves       {string.Join(", ", MetadataResponses.ServedNames(response))}");
            return 0;
        }
        catch (VmMetadataException ex)
        {
            Console.Error.WriteLine($"The block cannot be used, so the VM gets no host token and no metadata. {ex.Message}");
            return 1;
        }
    }

    public static async Task<int> MetadataFinishAsync(string nameOrId, string result)
    {
        if (!ProvisioningStatus.IsFinishResult(result))
        {
            return Usage();
        }

        var vms = new WmiHyperVHost();
        if (await FindVmAsync(vms, nameOrId) is not { } vm)
        {
            return 1;
        }

        var handler = new MetadataRequestHandler(vms, Options.Create(LoadOptions()), TimeProvider.System, Microsoft.Extensions.Logging.Abstractions.NullLogger<MetadataRequestHandler>.Instance);
        var response = await handler.HandleAsync(vm.Id, new Proof.Shared.MetadataRequest(Proof.Shared.MetadataOperations.Finish, result), CancellationToken.None);
        if (response.Status != Proof.Shared.MetadataResponseStatus.Ok)
        {
            Console.Error.WriteLine($"Nothing was changed: {response.Status}. Run: proof-refresher metadata show --vm {vm.Id}");
            return 1;
        }

        Console.WriteLine($"Provisioning {response.Provisioning}; sensitive values cleared.");
        return 0;
    }

    public static async Task<int> MetadataNewInstanceIdAsync(string nameOrId)
    {
        var vms = new WmiHyperVHost();
        if (await FindVmAsync(vms, nameOrId) is not { } vm)
        {
            return 1;
        }

        var biosGuid = Guid.NewGuid();
        try
        {
            await vms.WriteBiosGuidAsync(vm.Id, biosGuid, CancellationToken.None);
        }
        catch (KvpWriteException ex)
        {
            Console.Error.WriteLine($"Hyper-V refused the change; the VM must be off. {ex.Message}");
            return 1;
        }

        Console.WriteLine($"Instance ID  {MetadataRequestHandler.InstanceIdFor(biosGuid)} (was {MetadataRequestHandler.InstanceIdFor(vm.BiosGuid)})");
        return 0;
    }

    private static async Task<VmSettings?> FindVmAsync(IVmNotes vms, string nameOrId)
    {
        var matches = (await vms.GetVmsAsync(CancellationToken.None))
            .Where(v => string.Equals(v.Name, nameOrId, StringComparison.OrdinalIgnoreCase)
                || (Guid.TryParse(nameOrId, out var id) && v.Id == id))
            .ToList();
        switch (matches.Count)
        {
            case 1:
                return matches[0];
            case 0:
                Console.Error.WriteLine($"No VM named '{nameOrId}' or with that ID.");
                return null;
            default:
                Console.Error.WriteLine($"{matches.Count} VMs are named '{nameOrId}'. Use an ID: {string.Join(", ", matches.Select(v => v.Id))}");
                return null;
        }
    }

    public static async Task<int> OnceAsync(string[] args)
    {
        string? only = null;
        if (args is ["--vm", var vm])
        {
            only = vm;
        }
        else if (args.Length != 0)
        {
            return Usage();
        }

        VerifyMachineSettings();
        using var host = CreateBuilder([]).Build();
        var refresher = host.Services.GetRequiredService<TokenRefresher>();
        var pass = await refresher.RefreshAsync(
            CancellationToken.None,
            force: true,
            filter: only is null ? null : v => string.Equals(v.Name, only, StringComparison.OrdinalIgnoreCase) || string.Equals(v.Id, only, StringComparison.OrdinalIgnoreCase));

        if (only is not null && pass.Running == 0)
        {
            Console.Error.WriteLine($"No running VM named '{only}' or with that ID.");
            return 1;
        }

        foreach (var r in pass.Results)
        {
            Console.WriteLine(r.Outcome switch
            {
                VmTokenOutcome.Written =>
                    $"ok      {r.Vm.Id}  {r.Vm.Name}  {Proof.Shared.ProofSubjects.For(r.Identity!, r.Vm.Id)}, tags [{string.Join(", ", r.Identity!.SecurityTags)}], "
                    + $"jti {r.Jti}, expires {r.Expires:O}{(r.VmNameOmitted ? " (vm_name omitted)" : "")}",
                VmTokenOutcome.NotEnrolled => $"none    {r.Vm.Id}  {r.Vm.Name}  no identity block in its notes, so no token",
                VmTokenOutcome.Refused => $"refused {r.Vm.Id}  {r.Vm.Name}  no token. {r.Detail}",
                _ => $"failed  {r.Vm.Id}  {r.Vm.Name}  {r.Detail}",
            });
        }

        Console.WriteLine($"{pass.Running} running, {pass.Written} written, {pass.Refused} refused, {pass.Failed} failed.");
        return pass.Refused == 0 && pass.Failed == 0 ? 0 : 1;
    }

    private static HostApplicationBuilder CreateBuilder(string[] args)
    {
        // As a service the working directory is System32, so settings are found next to the executable.
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
        {
            Args = args,
            ContentRootPath = AppContext.BaseDirectory,
        });
        // Machine settings sit outside the install directory so upgrades keep them. Environment variables and
        // arguments are added again after them so they still win.
        builder.Configuration.AddJsonFile(MachineSettingsPath, optional: true, reloadOnChange: false);
        builder.Configuration.AddEnvironmentVariables();
        builder.Configuration.AddCommandLine(args);

        builder.Services.AddOptions<RefresherOptions>()
            .BindConfiguration(RefresherOptions.SectionName)
            .ValidateOnStart();
        builder.Services.AddSingleton<IValidateOptions<RefresherOptions>, RefresherOptionsValidator>();

        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddMetrics();
        builder.Services.AddSingleton<WmiHyperVHost>();
        builder.Services.AddSingleton<IHyperVHost>(sp => sp.GetRequiredService<WmiHyperVHost>());
        builder.Services.AddSingleton<IVmNotes>(sp => sp.GetRequiredService<WmiHyperVHost>());
        builder.Services.AddSingleton(sp => HostKeyStore.Open(sp.GetRequiredService<IOptions<RefresherOptions>>().Value.HostKeyName));
        builder.Services.AddSingleton<HostTokenSigner>();
        builder.Services.AddSingleton<TokenRefresher>();
        return builder;
    }

    private static string MachineSettingsPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Proof", "refresher.json");

    /// <summary>
    /// Refuses machine settings that someone other than SYSTEM or an administrator could have changed: they name the
    /// host and its key.
    /// </summary>
    private static void VerifyMachineSettings()
    {
        if (Proof.Shared.SettingsFileSecurity.FindProblem(MachineSettingsPath) is { } problem)
        {
            throw new InvalidOperationException($"Refusing the machine settings. {problem}");
        }
    }

    /// <summary>Options for the key commands. The issuer URL is not needed to manage the key.</summary>
    private static RefresherOptions LoadOptions()
    {
        VerifyMachineSettings();
        var configuration = new ConfigurationBuilder()
            .SetBasePath(AppContext.BaseDirectory)
            .AddJsonFile("appsettings.json", optional: true)
            .AddJsonFile(MachineSettingsPath, optional: true)
            .AddEnvironmentVariables()
            .Build();
        var options = new RefresherOptions();
        configuration.GetSection(RefresherOptions.SectionName).Bind(options);

        var errors = new RefresherOptionsValidator().Validate(null, options).Failures?
            .Where(f => !f.StartsWith("Proof:IssuerUrl", StringComparison.Ordinal))
            .ToList() ?? [];
        if (errors.Count > 0)
        {
            throw new OptionsValidationException(RefresherOptions.SectionName, typeof(RefresherOptions), errors);
        }

        return options;
    }

    /// <summary>The allowlist entry for this host, on stdout so it can be piped into a pull request.</summary>
    private static void PrintEntry(RefresherOptions options, ECDsa key)
    {
        var jwk = Proof.Shared.ProofKeys.CreatePublicJwk(key);
        Console.Error.WriteLine("Add this entry under hosts: in the issuer allowlist (or add the key to this host's existing entry):");
        Console.WriteLine($"  - host: {options.HostId}");
        Console.WriteLine("    keys:");
        Console.WriteLine($"      - kid: {jwk.Kid}");
        Console.WriteLine("        status: active");
        Console.WriteLine($"        jwk: {{ kty: EC, crv: P-256, x: {jwk.X}, y: {jwk.Y} }}");
    }
}
