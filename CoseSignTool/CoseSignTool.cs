// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool;
/// <summary>
/// Command line interface for COSE signing and validation operations.
/// </summary>
public class CoseSignTool
{
    private enum Verbs
    {
        Sign, Validate, Get, Unknown
    }

    private static Verbs Verb = Verbs.Unknown;
    private static readonly Dictionary<string, IPluginCommand> PluginCommands = new();
    internal static readonly CertificateProviderPluginManager CertificateProviderManager = new();

    #region public methods
    /// <summary>
    /// The entry point for the CoseSignTool application.
    /// Captures command line input and passes it to the specified command handler.
    /// </summary>
    /// <param name="args">The command line arguments.</param>
    /// <returns>An exit code indicating success or failure.</returns>
    public static int Main(string[] args)
    {
        // Load plugins before processing commands
        LoadPlugins();

        // Check for 'help <provider-name>' command first (before checking IsNullOrHelp)
        // If it's just 'help' without a provider name, show general help
        if (args.Length > 0 && args[0].Equals("help", StringComparison.OrdinalIgnoreCase))
        {
            // Show help based on whether specific provider help is requested
            return (int)(args.Length > 1 
                ? ShowProviderHelp(args.Skip(1).ToArray())
                : Usage(GetUsageString()));
        }

        // Make sure we have a verb and at least one argument, and that neither of the first two arguments are help requests.
        if (args.Length == 0 || IsNullOrHelp(args[0]))
        {
            return (int)Usage(GetUsageString());
        }

        // Check if it's a plugin command first
        if (PluginCommands.TryGetValue(args[0].ToLowerInvariant(), out IPluginCommand? pluginCommand))
        {
            return (int)RunPluginCommand(pluginCommand, args.Skip(1).ToArray());
        }

        // Otherwise, try to parse as a built-in verb
        if (!Enum.TryParse(args[0], ignoreCase: true, out Verb))
        {
            return (int)Usage(GetUsageString());
        }

        if (args.Length == 1 || IsNullOrHelp(args[1]))
        {
            string usageString = Verb switch
            {
                Verbs.Sign => SignCommand.Usage,
                Verbs.Validate => ValidateCommand.Usage,
                Verbs.Get => GetCommand.Usage,
                _ => GetUsageString(),
            };

            return (int)Usage(usageString);
        }

        try
        {
            return (int)RunCommand(Verb, args.Skip(1).ToArray());
        }
        catch (Exception ex)
        {
            ExitCode code = ex switch
            {
                ArgumentNullException => ExitCode.MissingRequiredOption,
                ArgumentOutOfRangeException => ExitCode.MissingArgumentValue,
                _ => ExitCode.UnknownError,
            };

            return (int)Fail(code, ex);
        }
    }

    private static bool IsNullOrHelp(string arg) => arg is null || arg.EndsWith('?') || arg.EndsWith("help", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Shows detailed help documentation for a specific certificate provider.
    /// </summary>
    /// <param name="args">The command arguments, where the first argument should be the provider name.</param>
    /// <returns>An exit code indicating success or failure.</returns>
    private static ExitCode ShowProviderHelp(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Error: Provider name required. Usage: CoseSignTool help <provider-name>");
            Console.Error.WriteLine();
            
            if (CertificateProviderManager.Providers.Count > 0)
            {
                Console.Error.WriteLine("Available certificate providers:");
                foreach (string key in CertificateProviderManager.Providers.Keys)
                {
                    ICertificateProviderPlugin? provider = CertificateProviderManager.GetProvider(key);
                    if (provider != null)
                    {
                        Console.Error.WriteLine($"  {key,-30} {provider.Description}");
                    }
                }
            }
            else
            {
                Console.Error.WriteLine("No certificate provider plugins are currently loaded.");
            }
            
            return ExitCode.MissingRequiredOption;
        }

        string providerName = args[0].ToLowerInvariant();
        ICertificateProviderPlugin? plugin = CertificateProviderManager.GetProvider(providerName);
        
        if (plugin == null)
        {
            Console.Error.WriteLine($"Error: Certificate provider '{providerName}' not found.");
            Console.Error.WriteLine();
            
            if (CertificateProviderManager.Providers.Count > 0)
            {
                Console.Error.WriteLine("Available certificate providers:");
                foreach (string availableProvider in CertificateProviderManager.Providers.Keys)
                {
                    ICertificateProviderPlugin? provider = CertificateProviderManager.GetProvider(availableProvider);
                    if (provider != null)
                    {
                        Console.Error.WriteLine($"  {availableProvider,-30} {provider.Description}");
                    }
                }
            }
            
            return ExitCode.MissingRequiredOption;
        }

        // Display detailed provider documentation
        Console.WriteLine();
        Console.WriteLine($"Certificate Provider: {plugin.ProviderName}");
        Console.WriteLine($"Description: {plugin.Description}");
        Console.WriteLine();
        Console.WriteLine(plugin.GetUsageDocumentation());
        Console.WriteLine();
        
        return ExitCode.Success;
    }

    /// <summary>
    /// Loads plugins from the plugins directory and registers their commands.
    /// For security reasons, plugins are only loaded from the "plugins" subdirectory.
    /// </summary>
    private static void LoadPlugins()
    {
        try
        {
            // Use AppContext.BaseDirectory which works for both regular and single-file deployments
            string executableDirectory = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            
            // Only load plugins from the authorized "plugins" subdirectory
            string pluginsDirectory = Path.Join(executableDirectory, "plugins");

            // Load command plugins
            IEnumerable<ICoseSignToolPlugin> plugins = PluginLoader.DiscoverPlugins(pluginsDirectory);
            
            foreach (ICoseSignToolPlugin plugin in plugins)
            {
                try
                {
                    plugin.Initialize();
                    
                    foreach (IPluginCommand command in plugin.Commands)
                    {
                        string commandKey = command.Name.ToLowerInvariant();
                        if (!PluginCommands.ContainsKey(commandKey))
                        {
                            PluginCommands[commandKey] = command;
                        }
                        else
                        {
                            Console.Error.WriteLine($"Warning: Command '{command.Name}' from plugin '{plugin.Name}' conflicts with an existing command and will be ignored.");
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Warning: Failed to initialize plugin '{plugin.Name}': {ex.Message}");
                }
            }

            // Load certificate provider plugins
            CertificateProviderManager.DiscoverAndLoadPlugins(pluginsDirectory);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Warning: Plugin loading failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Creates a SignCommand, ValidateCommand, or GetCommand instance based on raw command line input and then runs the command.
    /// </summary>
    /// <param name="verb">The command to execute.</param>
    /// <param name="args">The command line arguments passed after the verb is specified.</param>
    /// <returns>An exit code indicating success or failure.</returns>
    private static ExitCode RunCommand(Verbs verb, string[] args)
    {
        CommandLineConfigurationProvider? provider;
        string? badArg;

        try
        {
            switch (verb)
            {
                case Verbs.Sign:
                    Dictionary<string, string> signOptions = GetSignOptionsWithCertProvider(args);
                    provider = CoseCommand.LoadCommandLineArgs(args, signOptions, out badArg);
                    if (provider is null)
                    {
                        return Usage(SignCommand.Usage, badArg);
                    }
                    SignCommand signCommand = new(provider);
                    signCommand.SetCertificateProviderPluginManager(CertificateProviderManager);
                    return signCommand.Run();
                case Verbs.Validate:
                    provider = CoseCommand.LoadCommandLineArgs(args, ValidateCommand.Options, out badArg);
                    return (provider is null) ? Usage(ValidateCommand.Usage, badArg) : new ValidateCommand(provider).Run();
                case Verbs.Get:
                    provider = CoseCommand.LoadCommandLineArgs(args, GetCommand.Options, out badArg);
                    return (provider is null) ? Usage(GetCommand.Usage, badArg) : new GetCommand(provider).Run();
                default:
                    return ExitCode.InvalidArgumentValue;
            }
        }
        catch (FileNotFoundException ex)
        {
            return Fail(ExitCode.UserSpecifiedFileNotFound, ex);
        }
        catch (InvalidOperationException ex)
        {
            return Fail(ExitCode.InvalidArgumentValue, ex);
        }
    }

    /// <summary>
    /// Builds the sign command options dictionary, merging in certificate provider plugin options
    /// if a --cp / --CertProvider / --cert-provider flag is found in the args.
    /// This allows the plugin to project its options into the sign command's arg parser.
    /// </summary>
    /// <param name="args">The command line arguments (after the verb).</param>
    /// <returns>The options dictionary, possibly merged with provider-specific options.</returns>
    private static Dictionary<string, string> GetSignOptionsWithCertProvider(string[] args)
    {
        string? providerName = FindCertProviderInArgs(args);
        if (providerName is null)
        {
            return SignCommand.Options;
        }

        ICertificateProviderPlugin? plugin = CertificateProviderManager.GetProvider(providerName);
        if (plugin is null)
        {
            // Return base options — the error will surface later in LoadSigningKeyProviderFromPlugin
            // with a clear "provider not found" message.
            return SignCommand.Options;
        }

        // Merge provider-specific options into a copy of SignCommand.Options
        Dictionary<string, string> merged = new(SignCommand.Options);
        foreach (KeyValuePair<string, string> kvp in plugin.GetProviderOptions().Where(kvp => !merged.ContainsKey(kvp.Key)))
        {
            merged[kvp.Key] = kvp.Value;
        }

        return merged;
    }

    /// <summary>
    /// Pre-scans command line arguments to find the certificate provider name.
    /// Applies the same prefix normalization as CleanArgs (/, - become --) to match
    /// the known cert provider aliases.
    /// </summary>
    /// <param name="args">The command line arguments (after the verb).</param>
    /// <returns>The provider name if found; null otherwise.</returns>
    private static string? FindCertProviderInArgs(string[] args)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            string arg = args[i];

            // Normalize prefix the same way CleanArgs does: / or single - becomes --
            if (arg.StartsWith('/') || (arg.StartsWith('-') && !arg.StartsWith("--")))
            {
                arg = $"--{arg.AsSpan(1)}";
            }

            if (arg.Equals("--cp", StringComparison.OrdinalIgnoreCase) ||
                arg.Equals("--CertProvider", StringComparison.OrdinalIgnoreCase) ||
                arg.Equals("--cert-provider", StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    /// <summary>
    /// Runs a plugin command with the provided arguments.
    /// </summary>
    /// <param name="command">The plugin command to execute.</param>
    /// <param name="args">The command line arguments.</param>
    /// <returns>An exit code indicating success or failure.</returns>
    private static ExitCode RunPluginCommand(IPluginCommand command, string[] args)
    {
        if (command is ISigningCommand signingCommand)
        {
            return RunSigningPluginCommand(signingCommand, args);
        }

        CommandLineConfigurationProvider? provider;
        string? badArg;

        try
        {
            // Convert plugin options (key -> description format) to switch mappings (--key -> key format)
            // The Options dictionary from plugins uses { "option-name", "description" } format
            // but CommandLineConfigurationProvider needs { "--option-name", "option-name" } format
            Dictionary<string, string> commandOptions = new();
            foreach (var option in command.Options)
            {
                commandOptions[$"--{option.Key}"] = option.Key;
            }

            // Add universal logging options
            commandOptions["--verbose"] = "verbose";
            commandOptions["-v"] = "verbose";
            commandOptions["--quiet"] = "quiet";
            commandOptions["-q"] = "quiet";
            commandOptions["--verbosity"] = "verbosity";

            // Preprocess args to handle boolean flags without values
            // CommandLineConfigurationProvider requires a value for each switch, so we add "true" for
            // boolean flags that don't have an explicit value
            args = PreprocessBooleanFlags(args, commandOptions, command.BooleanOptions);

            provider = CoseCommand.LoadCommandLineArgs(args, commandOptions, out badArg);
            if (provider is null)
            {
                return Usage(command.Usage, badArg);
            }

            // Build configuration from the provider
            IConfigurationRoot configuration = new ConfigurationBuilder()
                .AddCommandLine(args, commandOptions)
                .Build();

            // Configure logging based on command-line flags
            IPluginLogger logger = CreateLoggerFromConfiguration(configuration);
            command.SetLogger(logger);

            PluginExitCode result = command.ExecuteAsync(configuration).GetAwaiter().GetResult();
            return (ExitCode)(int)result;
        }
        catch (FileNotFoundException ex)
        {
            return Fail(ExitCode.UserSpecifiedFileNotFound, ex);
        }
        catch (Exception ex)
        {
            return Fail(ExitCode.UnknownError, ex);
        }
    }

    /// <summary>
    /// Runs a signing plugin with the built-in sign command's options and implementation.
    /// </summary>
    /// <param name="command">The plugin operation applied after signing.</param>
    /// <param name="args">Signing and plugin command arguments.</param>
    /// <returns>The combined operation's exit code.</returns>
    internal static ExitCode RunSigningPluginCommand(ISigningCommand command, string[] args)
    {
        try
        {
            Dictionary<string, string> options = new(GetSignOptionsWithCertProvider(args), StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, string> option in command.Options)
            {
                options.TryAdd($"--{option.Key}", option.Key);
            }

            options["--verbose"] = "verbose";
            options["--quiet"] = "quiet";
            options["--verbosity"] = "verbosity";
            options["--v"] = "verbose";
            options["--q"] = "quiet";

            CommandLineConfigurationProvider? provider = CoseCommand.LoadCommandLineArgs(args, options, out string? badArg);
            if (provider is null)
            {
                return Usage($"{command.Usage}{Environment.NewLine}{SignCommand.Usage}", badArg);
            }

            if (provider.TryGet(nameof(SignCommand.PayloadFile), out string? payloadPath) && payloadPath == "-")
            {
                provider.Set(nameof(SignCommand.PayloadFile), null);
            }

            using ConfigurationRoot configuration = new(new List<IConfigurationProvider> { provider });
            SignCommand signCommand = new(provider);
            signCommand.SetCertificateProviderPluginManager(CertificateProviderManager);
            command.SetLogger(signCommand.PipeOutput
                ? new ConsolePluginLogger(LogLevel.Quiet)
                : CreateLoggerFromConfiguration(configuration));

            return (ExitCode)(int)command.ExecuteAsync(
                configuration,
                (defaultProvider, processSignatureAsync, cancellationToken) =>
                {
                    ExitCode result = signCommand.Run(defaultProvider, processSignatureAsync, cancellationToken);
                    configuration[nameof(SignCommand.SignatureFile)] = signCommand.PipeOutput ? null : signCommand.SignatureFile?.FullName;
                    return Task.FromResult((PluginExitCode)(int)result);
                }).ConfigureAwait(false).GetAwaiter().GetResult();
        }
        catch (FileNotFoundException ex)
        {
            return Fail(ExitCode.UserSpecifiedFileNotFound, ex);
        }
        catch (ArgumentException ex)
        {
            return Fail(ExitCode.InvalidArgumentValue, ex);
        }
        catch (InvalidOperationException ex)
        {
            return Fail(ExitCode.InvalidArgumentValue, ex);
        }
    }

    /// <summary>
    /// Creates a logger instance based on configuration settings.
    /// </summary>
    /// <param name="configuration">The configuration containing verbosity settings.</param>
    /// <returns>A configured logger instance.</returns>
    private static IPluginLogger CreateLoggerFromConfiguration(IConfiguration configuration)
    {
        string? verbosity = configuration["verbosity"];
        string? quiet = configuration["quiet"];
        string? verbose = configuration["verbose"];

        LogLevel logLevel = LogLevel.Normal;

        if (!string.IsNullOrEmpty(quiet) && (quiet.ToLowerInvariant() == "true" || string.IsNullOrEmpty(quiet)))
        {
            logLevel = LogLevel.Quiet;
        }
        else if (!string.IsNullOrEmpty(verbose) && (verbose.ToLowerInvariant() == "true" || string.IsNullOrEmpty(verbose)))
        {
            logLevel = LogLevel.Verbose;
        }
        else if (verbosity?.ToLowerInvariant() == "verbose")
        {
            logLevel = LogLevel.Verbose;
        }
        else if (verbosity?.ToLowerInvariant() == "quiet")
        {
            logLevel = LogLevel.Quiet;
        }

        return new ConsolePluginLogger(logLevel);
    }

    /// <summary>
    /// Gets the usage string including both built-in commands and plugin commands.
    /// </summary>
    /// <returns>The complete usage string.</returns>
    private static string GetUsageString()
    {
        StringBuilder usageBuilder = new StringBuilder();
        usageBuilder.AppendLine(CoseCommand.Usage);

        if (PluginCommands.Count > 0)
        {
            usageBuilder.AppendLine();
            usageBuilder.AppendLine("Plugin Commands:");
            foreach (KeyValuePair<string, IPluginCommand> kvp in PluginCommands.OrderBy(x => x.Key))
            {
                usageBuilder.AppendLine($"  {kvp.Key,-12} {kvp.Value.Description}");
            }
            usageBuilder.AppendLine();
            usageBuilder.AppendLine("For help with a specific plugin command, use: CoseSignTool <command> --help");
        }

        if (CertificateProviderManager.Providers.Count > 0)
        {
            usageBuilder.AppendLine();
            usageBuilder.AppendLine("Certificate Providers:");
            foreach (KeyValuePair<string, ICertificateProviderPlugin> kvp in CertificateProviderManager.Providers.OrderBy(x => x.Key))
            {
                usageBuilder.AppendLine($"  {kvp.Key,-25} {kvp.Value.Description}");
            }
            usageBuilder.AppendLine();
            usageBuilder.AppendLine("To use a certificate provider with the sign command:");
            usageBuilder.AppendLine("  CoseSignTool sign <payload> --cert-provider <provider-name> [provider-options]");
            usageBuilder.AppendLine();
            usageBuilder.AppendLine("For detailed information about a certificate provider:");
            usageBuilder.AppendLine("  CoseSignTool help <provider-name>");
        }

        return usageBuilder.ToString();
    }

    /// <summary>
    /// Write a message to STDERR and then return an error code.
    /// </summary>
    /// <param name="errorCode">An error code representing the type of error.</param>
    /// <param name="ex">An Exception to surface data from.</param>
    /// <param name="message">An optional error message. If left blank, will print ex.Message.</param>
    /// <returns>The error code.</returns>
    public static ExitCode Fail(ExitCode errorCode, Exception? ex, string? message = null)
    {
        string text = $"COSE {Verb} failed.{Environment.NewLine}" +
            $"{(message is not null ? $"{message}{Environment.NewLine}" : string.Empty)}" +
            $"{(ex is not null ? $"{ex.Message}{Environment.NewLine}" : string.Empty)}" +
            $"{(ex?.InnerException is not null ? $"{ex.InnerException.Message}{Environment.NewLine}" : string.Empty)}";

        Console.Error.WriteLine(text);

        return errorCode;
    }

    /// <summary>
    /// Prints command line usage to the console and returns an exit code.
    /// </summary>
    /// <returns>An exit code indicating that help was requested.</returns>
    public static ExitCode Usage(string content, string? badArg = null)
    {
        string argText = badArg is null ? string.Empty : $"Error: Command line argument {badArg} was not recognized.\r\n\r\n";
        Console.WriteLine(argText + content);
        return badArg is null ? ExitCode.HelpRequested : ExitCode.UnknownArgument;
    }

    /// <summary>
    /// Known boolean flags that should be treated as true when specified without a value.
    /// Only includes universal flags added by CoseSignTool itself, not plugin-specific options.
    /// Plugin-specific boolean flags are provided via IPluginCommand.BooleanOptions.
    /// </summary>
    private static readonly HashSet<string> UniversalBooleanFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--verbose",
        "-v",
        "--quiet",
        "-q"
    };

    /// <summary>
    /// Preprocesses command line arguments to handle boolean flags that don't have explicit values.
    /// For recognized boolean flags, if no value follows, "true" is inserted.
    /// </summary>
    /// <param name="args">The original command line arguments.</param>
    /// <param name="switchMappings">The switch mappings for the command.</param>
    /// <param name="pluginBooleanOptions">Boolean options provided by the plugin command.</param>
    /// <returns>The preprocessed arguments with boolean flags expanded.</returns>
    private static string[] PreprocessBooleanFlags(string[] args, Dictionary<string, string> switchMappings, IReadOnlyCollection<string> pluginBooleanOptions)
    {
        // Build a combined set of boolean flags: universal flags + plugin-specific flags
        HashSet<string> booleanFlags = new(UniversalBooleanFlags, StringComparer.OrdinalIgnoreCase);
        foreach (string option in pluginBooleanOptions)
        {
            booleanFlags.Add($"--{option}");
        }

        List<string> result = new();
        
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            result.Add(arg);
            
            // Check if this is a boolean flag
            if (booleanFlags.Contains(arg) && switchMappings.ContainsKey(arg))
            {
                // Check if next arg is a value or another flag (or end of args)
                bool needsValue = i + 1 >= args.Length || 
                                  args[i + 1].StartsWith("-") || 
                                  args[i + 1].StartsWith("/");
                
                if (needsValue)
                {
                    // Insert "true" as the value for this boolean flag
                    result.Add("true");
                }
            }
        }
        
        return result.ToArray();
    }
    #endregion
}