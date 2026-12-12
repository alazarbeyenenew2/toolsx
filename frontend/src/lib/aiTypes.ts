export interface AiProvider {
  id: string
  name: string
  kind: 'openai' | 'anthropic'
  local: boolean
  models: string[]
  error?: string
}

export interface AiMessage { role: 'user' | 'assistant'; content: string }
export interface AiTarget { provider: string; model: string }

export interface AiChatRequest {
  targets: AiTarget[]
  system: string
  messages: AiMessage[]
  temperature?: number
  max_tokens?: number
}

export interface AiResult {
  provider: string
  model: string
  content: string
  stop_reason?: string
  error?: string
  duration_ms: number
  usage?: { input_tokens: number; output_tokens: number }
}
