import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useSyncExternalStore,
  type ReactNode,
} from "react";
import { ToggleWebClient } from "./client.js";
import type {
  BigSegmentsStatus,
  EvaluationResult,
  ToggleProviderState,
  ToggleWebClientOptions,
} from "./types.js";
import { VERSION } from "./version.js";

const ToggleClientContext = createContext<ToggleWebClient | null>(null);

export interface ToggleProviderProps {
  readonly client?: ToggleWebClient;
  readonly options?: ToggleWebClientOptions;
  readonly children: ReactNode;
}

export function ToggleProvider({ client, options, children }: ToggleProviderProps): ReactNode {
  const managedClient = useMemo(() => {
    if (client) {
      return client;
    }
    return new ToggleWebClient(options);
  }, [client, options]);

  useEffect(() => {
    void managedClient.start();
    if (!client) {
      return () => {
        managedClient.stop();
      };
    }
    return undefined;
  }, [managedClient, client]);

  return (
    <ToggleClientContext.Provider value={managedClient}>{children}</ToggleClientContext.Provider>
  );
}

/** Alias matching Blueprint §12.1 naming. */
export const ToggleFlagsProvider = ToggleProvider;

function useRequiredClient(): ToggleWebClient {
  const client = useContext(ToggleClientContext);
  if (!client) {
    throw new Error("Toggle hooks must be used within a <ToggleProvider>");
  }
  return client;
}

function useClientRevision(client: ToggleWebClient): number {
  return useSyncExternalStore(
    (onStoreChange) => client.subscribe(onStoreChange),
    () => client.getRevision(),
    () => client.getRevision(),
  );
}

export function useBooleanFlag(flagKey: string, defaultValue: boolean): EvaluationResult<boolean> {
  const client = useRequiredClient();
  const rev = useClientRevision(client);
  return useMemo(() => {
    void rev;
    return client.evaluateBoolean(flagKey, defaultValue);
  }, [client, flagKey, defaultValue, rev]);
}

export function useStringFlag(flagKey: string, defaultValue: string): EvaluationResult<string> {
  const client = useRequiredClient();
  const rev = useClientRevision(client);
  return useMemo(() => {
    void rev;
    return client.evaluateString(flagKey, defaultValue);
  }, [client, flagKey, defaultValue, rev]);
}

export function useNumberFlag(flagKey: string, defaultValue: number): EvaluationResult<number> {
  const client = useRequiredClient();
  const rev = useClientRevision(client);
  return useMemo(() => {
    void rev;
    return client.evaluateNumber(flagKey, defaultValue);
  }, [client, flagKey, defaultValue, rev]);
}

export function useObjectFlag<T extends Record<string, unknown> | unknown[]>(
  flagKey: string,
  defaultValue: T,
): EvaluationResult<T> {
  const client = useRequiredClient();
  const rev = useClientRevision(client);
  return useMemo(() => {
    void rev;
    return client.evaluateObject(flagKey, defaultValue);
  }, [client, flagKey, defaultValue, rev]);
}

export function useToggleVersion(): string {
  const client = useContext(ToggleClientContext);
  return client ? client.getVersion() : VERSION;
}

export function useToggleState(): ToggleProviderState {
  const client = useRequiredClient();
  const rev = useClientRevision(client);
  void rev;
  return client.getState();
}

export function useBigSegmentsStatus(): BigSegmentsStatus {
  const client = useRequiredClient();
  const rev = useClientRevision(client);
  void rev;
  return client.getBigSegmentsStatus();
}

export function useToggleRefresh(): () => Promise<void> {
  const client = useRequiredClient();
  return useCallback(() => client.refresh(), [client]);
}
