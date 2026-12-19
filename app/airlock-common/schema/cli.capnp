@0xb5ce8d3c8a4a7d2f;

using Network = import "network.capnp";
using Supervisor = import "supervisor.capnp";
using Monitor = import "monitor.capnp";

# CLI server interface. The sandbox process serves it on a Unix socket for
# clients that attach to the running sandbox: `airlock exec` (new
# processes in the container), `airlock network forward` (ad-hoc port
# forwards), `airlock acp` (host MCP servers for an editor agent) and
# `airlock secrets reload` (new values of injected secrets). It
# is separate from the supervisor vsock RPC. It uses the process I/O and
# port forward types of the supervisor schema.
interface CliService {
  exec @0 (
    stdin :Supervisor.Stdin,
    pty   :Supervisor.PtyConfig,
    cmd   :Text,
    args  :List(Text),
    cwd   :Text,
    env   :List(Text),
  ) -> (proc :Supervisor.Process);

  # Opens one connection to a guest loopback port. Serves
  # `--mode=guest`: the CLI calls it once for each accepted host
  # connection. The server relays the call to
  # `Supervisor.connectToGuestPort`.
  connectToGuestPort @1 (port :UInt16, client :Network.TcpSink) -> (server :Network.TcpSink);

  # Binds a guest loopback port and relays each accepted connection to
  # the host. Serves `--mode=host`. The server relays the call to
  # `Supervisor.bindHostPort`. The guest listener closes when the client
  # releases `handle` or disconnects.
  bindHostPort @2 (port :UInt16, connector :Supervisor.LocalConnector) -> (handle :Supervisor.ListenHandle);

  # Serves one more host MCP server to the guest. The server checks
  # `session` and `name` and passes the call to `Supervisor.addMcpServer`.
  # The route closes when the client releases `grant` or disconnects.
  addMcpServer @3 (session :Text, name :Text, host :Supervisor.McpHost) -> (grant :Supervisor.McpGrant);

  # Removes this connection from the connection count. Each connection
  # holds the sandbox from its accept until it closes. After this call, the
  # connection does not hold the sandbox, and it closes at the shutdown.
  # `stopping` is `true` if the sandbox stops, for example because this was
  # the last connection. `airlock network forward` calls it, and `airlock
  # start` after its main command.
  unref @4 () -> (stopping :Bool);

  # Stops the sandbox now. The shutdown closes all connections.
  stop @5 () -> ();

  # Number of connections that hold the sandbox, and `true` if the
  # sandbox stops.
  status @6 () -> (connections :UInt32, stopping :Bool);

  # All notices of the sandbox since its boot, oldest first. The sandbox
  # never removes a notice. Thus each call returns the full list, and a
  # client finds the new notices by their `seqno`.
  notices @7 () -> (notices :List(Notice));

  # Starts a monitor feed to `sink`: network events, guest stats and policy
  # changes. Returns the control of the feed, the host project dir and the
  # current policy. The feed stops when the client releases `control`,
  # disconnects, or when a sink call fails.
  monitor @8 (sink :Monitor.MonitorSink) -> (
    control     :Monitor.MonitorControl,
    projectPath :Text,
    policy      :Monitor.Policy,
  );

  # The secrets that the network rules of the sandbox inject: the masked
  # `[env]` entries with their value templates from the config. The client
  # resolves the templates on the host and gives the values to
  # `updateSecrets`. The list has no values.
  injectedSecrets @9 () -> (secrets :List(SecretTemplate));

  # Replaces the real values of injected secrets while the sandbox runs.
  # The guest keeps its surrogates. Requests that start after the call use
  # the new values, also on open connections. The server checks all values
  # first. If one is not valid, no value changes and the call fails.
  # `changed` has the names whose value changed.
  updateSecrets @10 (secrets :List(SecretValue)) -> (changed :List(Text));
}

# The value template of one injected secret (see `injectedSecrets`).
struct SecretTemplate {
  name     @0 :Text;
  # The `value` of the `[env]` entry, with `${NAME}` references.
  template @1 :Text;
  # `true` if the `[env]` entry is optional.
  optional @2 :Bool;
}

# The new real value of one injected secret (see `updateSecrets`).
struct SecretValue {
  name  @0 :Text;
  value @1 :Text;
}

# A message of the sandbox for the user, for example a warning of the
# start or a refused browser request.
struct Notice {
  # Number of the notice. The first notice has 1, and each next notice has
  # one more.
  seqno @0 :UInt64;
  text  @1 :Text;
}
