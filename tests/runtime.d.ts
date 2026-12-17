// Keep Workers globals out of Node tests. The ambient Worker Buffer is untyped.
import type {
  D1Database as WorkerD1Database,
  D1PreparedStatement as WorkerD1PreparedStatement,
  ExecutionContext as WorkerExecutionContext,
  Socket as WorkerSocket,
  SocketInfo as WorkerSocketInfo,
} from '@cloudflare/workers-types'
declare global {
  type D1Database = WorkerD1Database
  type D1PreparedStatement = WorkerD1PreparedStatement
  type ExecutionContext = WorkerExecutionContext
  type Socket = WorkerSocket
  type SocketInfo = WorkerSocketInfo
  type Fetcher = { fetch: typeof fetch }
  type DurableObjectNamespace = { getByName(name: string): Fetcher }
}
