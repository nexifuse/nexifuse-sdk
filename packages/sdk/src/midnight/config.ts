/**
 * Midnight endpoint config for a *project* (Hub / Core / demo).
 *
 * The SDK never hard-codes a proof-server URL. Different projects target different
 * Midnight networks (preprod vs mainnet), and proving is supplied by the project —
 * currently Arkhia Midnight ZkPaaS (binary `/prove-tx`, optional `/prove-batch`).
 *
 * Pass the resulting `proofServer` base URL into Midnight's
 * `httpClientProofProvider(proofServer, zkConfigProvider)` (it appends `/prove-tx`).
 */

/** Midnight ledger / wallet network id. */
export type MidnightNetwork = 'mainnet' | 'preprod' | 'testnet' | 'preview' | 'undeployed';

/** Arkhia ZkPaaS path segment (user docs use `testnet`; mainnet when Arkhia enables it). */
export type ArkhiaZkPaasNetwork = 'testnet' | 'mainnet';

/** Indexer, node, and proof-server URLs for one network, from `resolveMidnightEndpoints`. */
export interface MidnightEndpoints {
  network: MidnightNetwork;
  indexer: string;
  indexerWS: string;
  node: string;
  /**
   * Proof-server *base* URL (no trailing slash, no `/prove-tx`).
   * Example Arkhia: `https://starter.arkhia.io/midnight/zkpaas/testnet/<API_KEY>`
   */
  proofServer: string;
}

/**
 * Options for `arkhiaZkPaasUrl` and the `/prove-tx` / `/prove-batch` URL builders. `apiKey`
 * becomes a path segment of the returned URL; an empty or blank key throws.
 */
export interface ArkhiaZkPaasOptions {
  apiKey: string;
  /** Defaults to `testnet` (Arkhia preprod / testnet ZkPaaS). */
  network?: ArkhiaZkPaasNetwork;
  /** Defaults to `https://starter.arkhia.io`. */
  baseUrl?: string | undefined;
}

/** Header that enables Arkhia's sponsored-wallet prove path (WIP on their side). */
export const ARKHIA_SPONSORED_HEADER = 'sponsored' as const;

/** Arkhia base URL used when `ArkhiaZkPaasOptions.baseUrl` is not set. */
export const DEFAULT_ARKHIA_BASE = 'https://starter.arkhia.io';

/** Local proof-server bind used only when a project *explicitly* opts into local proving. */
export const LOCAL_PROOF_SERVER = 'http://127.0.0.1:6300';

function blockfrostEndpoints(network: 'mainnet' | 'preprod', projectId: string) {
  const query = `?project_id=${encodeURIComponent(projectId)}`;
  return {
    indexer: `https://midnight-${network}.blockfrost.io/api/v0${query}`,
    indexerWS: `wss://midnight-${network}.blockfrost.io/api/v0/ws${query}`,
    node: `https://rpc.midnight-${network}.blockfrost.io${query}`,
  };
}

function setting(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed === '' ? undefined : trimmed;
}

/**
 * Map a Midnight network id onto the Arkhia ZkPaaS path segment.
 * Preprod / preview / undeployed / testnet → Arkhia `testnet`; mainnet → `mainnet`.
 */
export function arkhiaNetworkFor(midnight: MidnightNetwork): ArkhiaZkPaasNetwork {
  return midnight === 'mainnet' ? 'mainnet' : 'testnet';
}

/** Arkhia ZkPaaS base URL (for `httpClientProofProvider`). */
export function arkhiaZkPaasUrl(opts: ArkhiaZkPaasOptions): string {
  const key = opts.apiKey?.trim();
  if (!key) throw new Error('Arkhia ZkPaaS requires apiKey');
  const base = (opts.baseUrl ?? DEFAULT_ARKHIA_BASE).replace(/\/$/, '');
  const net = opts.network ?? 'testnet';
  return `${base}/midnight/zkpaas/${net}/${key}`;
}

/** Full `/prove-tx` URL (binary body, up to ~20MB). */
export function arkhiaProveTxUrl(opts: ArkhiaZkPaasOptions): string {
  return `${arkhiaZkPaasUrl(opts)}/prove-tx`;
}

/**
 * Full `/prove-batch` URL (JSON; requires Arkhia project toggle "Enable ZkProve Batch").
 * Payload shape: `[{ "method": "/prove-tx", "payload": "0x..." }, ...]`
 */
export function arkhiaProveBatchUrl(opts: ArkhiaZkPaasOptions): string {
  return `${arkhiaZkPaasUrl(opts)}/prove-batch`;
}

/** One entry of the JSON array sent to Arkhia's `/prove-batch` (see `arkhiaProveBatchUrl`). */
export type ArkhiaBatchProveItem = {
  method: '/prove-tx';
  /** Hex-encoded unproven tx (`0x…`). Prefer single `/prove-tx` binary for large payloads. */
  payload: string;
};

/**
 * Input to `resolveMidnightEndpoints`. Set `proofServer` or `arkhiaApiKey`, or resolution
 * throws. Unset indexer and node URLs default to Blockfrost, which needs
 * `blockfrostProjectId`: mainnet for `mainnet`, and preprod for every other network.
 */
export interface ResolveMidnightEndpointsInput {
  network: MidnightNetwork;
  /**
   * Explicit proof-server base URL. Wins over Arkhia builders.
   * Use `local` as a shorthand for {@link LOCAL_PROOF_SERVER}.
   */
  proofServer?: string | undefined;
  /** Builds an Arkhia ZkPaaS URL when `proofServer` is omitted. */
  arkhiaApiKey?: string | undefined;
  arkhiaBaseUrl?: string | undefined;
  /** Override Arkhia path segment; defaults via {@link arkhiaNetworkFor}. */
  arkhiaNetwork?: ArkhiaZkPaasNetwork | undefined;
  /**
   * Blockfrost project id for the chosen network. Required unless `indexer`, `indexerWS`
   * and `node` (or, on mainnet, `rpcApiKey`) are all set. It becomes part of the default
   * URLs: keep them out of logs and browser code.
   */
  blockfrostProjectId?: string | undefined;
  /**
   * Legacy: key for the `rpc.mainnet.midnight.foundation` node, used on mainnet when `node`
   * is unset. Leave it unset to use Blockfrost, or pass a full URL as `node`.
   */
  rpcApiKey?: string | undefined;
  indexer?: string | undefined;
  indexerWS?: string;
  node?: string;
}

/**
 * Resolve Midnight endpoints for a project.
 *
 * Proof server is required: pass `proofServer`, or `arkhiaApiKey` to use Arkhia.
 * There is no silent default to localhost — projects that want a local server must
 * set `proofServer: 'local'` or `proofServer: 'http://127.0.0.1:6300'`.
 */
export function resolveMidnightEndpoints(input: ResolveMidnightEndpointsInput): MidnightEndpoints {
  const network = input.network;
  const projectId = setting(input.blockfrostProjectId) ?? '';
  const indexer = setting(input.indexer);
  const indexerWS = setting(input.indexerWS);
  const rpcApiKey = network === 'mainnet' ? setting(input.rpcApiKey) : undefined;
  const node = setting(input.node) ?? (rpcApiKey ? `https://rpc.mainnet.midnight.foundation/v1/${rpcApiKey}` : undefined);
  if (!projectId && !(indexer && indexerWS && node)) {
    // Blockfrost rejects requests without a project id; fail here rather than at first use.
    throw new Error(`${network} needs blockfrostProjectId, or explicit indexer, indexerWS and node URLs`);
  }
  const defaults = blockfrostEndpoints(network === 'mainnet' ? 'mainnet' : 'preprod', projectId);

  return {
    network,
    indexer: indexer ?? defaults.indexer,
    indexerWS: indexerWS ?? defaults.indexerWS,
    node: node ?? defaults.node,
    proofServer: resolveProofServer(input),
  };
}

/**
 * Resolve proof-server base URL from project settings / env-shaped input.
 * Never returns localhost unless the project asked for it.
 */
export function resolveProofServer(input: {
  proofServer?: string | undefined;
  arkhiaApiKey?: string | undefined;
  arkhiaBaseUrl?: string | undefined;
  arkhiaNetwork?: ArkhiaZkPaasNetwork | undefined;
  network?: MidnightNetwork | undefined;
}): string {
  const raw = input.proofServer?.trim();
  if (raw) {
    if (raw === 'local' || raw === 'localhost') return LOCAL_PROOF_SERVER;
    return raw.replace(/\/$/, '');
  }
  const key = input.arkhiaApiKey?.trim();
  if (key) {
    return arkhiaZkPaasUrl({
      apiKey: key,
      baseUrl: input.arkhiaBaseUrl,
      network: input.arkhiaNetwork ?? arkhiaNetworkFor(input.network ?? 'preprod'),
    });
  }
  throw new Error(
    'Midnight proof server is not configured. Set proofServer (or proofServer: "local") ' +
      'or arkhiaApiKey for Arkhia ZkPaaS. The SDK does not default to 127.0.0.1:6300.',
  );
}

/**
 * Read proof-server settings from process env (Hub / Core / demo).
 *
 *   MIDNIGHT_PROOF_SERVER   — full base URL, or `local`
 *   ARKHIA_API_KEY          — Arkhia ZkPaaS key (also MIDNIGHT_ARKHIA_API_KEY)
 *   ARKHIA_BASE_URL         — optional; default starter.arkhia.io
 *   MIDNIGHT_NETWORK        — mainnet | preprod | testnet | …
 */
export function proofServerFromEnv(
  env: Record<string, string | undefined> = typeof process !== 'undefined' ? process.env : {},
): string {
  return resolveProofServer({
    proofServer: env.MIDNIGHT_PROOF_SERVER,
    arkhiaApiKey: env.ARKHIA_API_KEY ?? env.MIDNIGHT_ARKHIA_API_KEY,
    arkhiaBaseUrl: env.ARKHIA_BASE_URL ?? env.MIDNIGHT_ARKHIA_BASE_URL,
    network: parseMidnightNetwork(env.MIDNIGHT_NETWORK) ?? 'preprod',
  });
}

/**
 * Parses a `MIDNIGHT_NETWORK` value (trimmed, case-insensitive) into a `MidnightNetwork`.
 * Returns `undefined` when `raw` is missing or empty, and throws on any other unknown value.
 */
export function parseMidnightNetwork(raw: string | undefined): MidnightNetwork | undefined {
  if (!raw) return undefined;
  const n = raw.trim().toLowerCase();
  if (n === 'mainnet' || n === 'preprod' || n === 'testnet' || n === 'preview' || n === 'undeployed') {
    return n;
  }
  throw new Error(`Unsupported MIDNIGHT_NETWORK="${raw}". Use mainnet | preprod | testnet | preview | undeployed.`);
}
