// API types of the logs module, derived from the Zod contract (contract.ts), not declared by hand. UI constants (the type list, protocols) are below.
import type { z } from 'zod'
import type * as C from './contract'

export type SourceKind = z.infer<typeof C.SourceKind>
export type Proto = z.infer<typeof C.Proto>
export type SourceState = z.infer<typeof C.SourceState>
export type LogSource = z.infer<typeof C.LogSource>
export type SourceInput = z.infer<typeof C.SourceInput>
export type SourceStorage = z.infer<typeof C.SourceStorage>
export type SourceReads = z.infer<typeof C.SourceReads>
export type SourceCoverage = z.infer<typeof C.SourceCoverage>
export type LearnedView = z.infer<typeof C.LearnedView>
export type LearnedRule = z.infer<typeof C.LearnedRule>
export type LearnedWaiting = { items: { source_id: string; name: string; state: 'ready' | 'like'; kind: SourceKind | null }[] }
export type LearnedDo = 'use' | 'not_now' | 'stop' | 'not_like'
export type ActivityItem = z.infer<typeof C.ActivityItem>
export type ActivityGroup = (typeof C.ACTIVITY_GROUPS)[number]
export type ActivityResponse = z.infer<typeof C.ActivityResponse>
export type LinesResponse = z.infer<typeof C.LinesResponse>
export type KnownItem = z.infer<typeof C.KnownItem>
export type KnownResponse = z.infer<typeof C.KnownResponse>
export type LogMirror = z.infer<typeof C.LogMirror>
export type SourcesResponse = z.infer<typeof C.SourcesResponse>
export type BoxTls = z.infer<typeof C.BoxTls>
export type UnknownSender = z.infer<typeof C.UnknownSender>
export type IgnoredSender = z.infer<typeof C.IgnoredSender>
export type UnknownSendersResponse = z.infer<typeof C.UnknownSendersResponse>
export type NewItem = z.infer<typeof C.NewItem>
export type SpikeItem = z.infer<typeof C.SpikeItem>
export type IocHit = z.infer<typeof C.IocHit>
export type IocPair = z.infer<typeof C.IocPair>
export type IocPairs = z.infer<typeof C.IocPairs>
export type SeenVia = 'span_dns' | 'span_sni' | 'span_http' | 'span_flow'
export type Digest = z.infer<typeof C.Digest>
export type LogEvent = z.infer<typeof C.LogEvent>
export type EventWindow = z.infer<typeof C.EventWindow>
export type EventsResponse = z.infer<typeof C.EventsResponse>
export type SiemFormat = z.infer<typeof C.SiemFormat>
export type SiemEvent = z.infer<typeof C.SiemEvent>
export type SiemConfig = z.infer<typeof C.SiemConfig>
export type SiemInput = z.infer<typeof C.SiemInput>

export const defaultPort = (p: Proto) => (p === 'tls' ? 6514 : 514)
export const SIEM_EVENTS: SiemEvent[] = ['findings', 'alerts', 'honeypot', 'bad_conn']
