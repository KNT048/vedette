// API types of the findings module — derived from the Zod contract (contract.ts), not declared by hand.
import type { z } from 'zod'
import type * as C from './contract'

export type KevInfo = z.infer<typeof C.KevInfo>
/** #825: the CVSS base score with its version and source; null on a row = no score known. */
export type Cvss = z.infer<typeof C.Cvss>
export type FindingAsset = z.infer<typeof C.FindingAsset>
/** Finding + device + KEV information (read from the real KEV, not from the project's recommendation pack). */
export type FindingRow = z.infer<typeof C.FindingRow>
export type CodeStep = z.infer<typeof C.CodeStep>
export type FirewallVendor = z.infer<typeof C.FirewallVendor>
export type FirewallGuide = z.infer<typeof C.FirewallGuide>
/** A confirmed mitigation pack (DATA_PIPELINE §4). Only packs with status=confirmed reach the box. */
export type MitigationPack = z.infer<typeof C.MitigationPack>
export type Indicator = z.infer<typeof C.Indicator>
export type CompromiseCheck = z.infer<typeof C.CompromiseCheck>
/** M2-1: the general compromise checks, not a recommendation for the CVE (mitigation INV-8; no firewall config). */
export type GeneralHardening = z.infer<typeof C.GeneralHardening>
export type AiResult = z.infer<typeof C.AiResult>
export type AiAnswer = z.infer<typeof C.AiAnswer>
export type AiAnswerKey = z.infer<typeof C.AiAnswerKey>
export type AppliedEntry = z.infer<typeof C.AppliedEntry>
export type FindingDetail = z.infer<typeof C.FindingDetail>
export type KnownVersion = z.infer<typeof C.KnownVersion>
export type ApplyItem = z.infer<typeof C.ApplyItem>
/** #825: Home's one read: open findings, the few to fix first, the 30-day trend, device and alert counts. */
export type HomeSummary = z.infer<typeof C.HomeSummary>
export type SummaryItem = z.infer<typeof C.SummaryItem>

// The findings model: one status per finding (contract.ts, "The findings model").
export type StatusCode = z.infer<typeof C.StatusCode>
export type OpenStatus = z.infer<typeof C.OpenStatus>
export type Resolution = z.infer<typeof C.Resolution>
export type Via = z.infer<typeof C.Via>
export type Verified = z.infer<typeof C.Verified>
export type Basis = z.infer<typeof C.Basis>
export type FixKind = z.infer<typeof C.FixKind>
export type SeverityBand = z.infer<typeof C.SeverityBand>
export type DeviceStatusCode = z.infer<typeof C.DeviceStatusCode>
export type QuestionKind = z.infer<typeof C.QuestionKind>
export type EventKind = z.infer<typeof C.EventKind>
export type DeviceRef = z.infer<typeof C.DeviceRef>
export type SoftwareRef = z.infer<typeof C.SoftwareRef>
/** The CVSS band and score of a CVE; null where used = "No score". */
export type CveSeverity = z.infer<typeof C.CveSeverity>
export type Reason = z.infer<typeof C.Reason>
export type Urgency = z.infer<typeof C.Urgency>
export type Verification = z.infer<typeof C.Verification>
export type Handled = z.infer<typeof C.Handled>
/** A handling as every reader of one gives it: the reports' handled rows carry no mitigation checks, the findings' always do. */
export type HandledLike = Omit<Handled, 'review_at' | 'review_due' | 'mitigation_seen' | 'watched_ports'> & Partial<Pick<Handled, 'review_at' | 'review_due' | 'mitigation_seen' | 'watched_ports'>>
export type Reopened = z.infer<typeof C.Reopened>
export type Held = z.infer<typeof C.Held>
export type HeldCause = z.infer<typeof C.HeldCause>
export type Fix = z.infer<typeof C.Fix>
/** The vendor's own CVE record lists the CVE only on other hardware than the model the device states (and why Vedette keeps it open). */
export type OtherHardware = z.infer<typeof C.OtherHardware>
export type CveRow = z.infer<typeof C.CveRow>
export type SeverityCounts = z.infer<typeof C.SeverityCounts>
export type StatusCounts = z.infer<typeof C.StatusCounts>
/** The device badge; null when the device has nothing open and no question. */
export type DeviceStatus = z.infer<typeof C.DeviceStatus>
export type DeviceCheck = z.infer<typeof C.DeviceCheck>
/** The one AI check of a stated line whose first match found no CVE (GET /findings/devices/{id}/first-match). */
export type FirstMatchCheck = z.infer<typeof C.FirstMatchCheck>
export type FixBlock = z.infer<typeof C.FixBlock>
export type DeviceCard = z.infer<typeof C.DeviceCard>
export type DeviceCards = z.infer<typeof C.DeviceCards>
export type FixDevice = z.infer<typeof C.FixDevice>
export type StepRest = z.infer<typeof C.StepRest>
export type FixCard = z.infer<typeof C.FixCard>
export type FixCards = z.infer<typeof C.FixCards>
export type InputItem = z.infer<typeof C.InputItem>
export type InputQuestionItem = z.infer<typeof C.InputQuestion>
export type InputUncheckedItem = z.infer<typeof C.InputUnchecked>
export type UncheckedAnswer = z.infer<typeof C.UncheckedAnswer>
export type InputUnconfirmedItem = z.infer<typeof C.InputUnconfirmed>
export type InputGroupItem = z.infer<typeof C.InputSoftwareGroup>
export type PossibleList = z.infer<typeof C.PossibleList>
export type ReviewList = z.infer<typeof C.ReviewList>
export type ReviewConfirmed = z.infer<typeof C.ReviewConfirmed>
export type AiResearch = z.infer<typeof C.AiResearch>
export type PossibleRow = z.infer<typeof C.PossibleRow>
export type PossibleDeferred = NonNullable<PossibleRow['deferred']>
export type PossibleCounts = z.infer<typeof C.PossibleCounts>
export type PossibleCheck = z.infer<typeof C.PossibleCheck>
export type UndecidedReason = z.infer<typeof C.Undecided>['reason']
export type PossibleCause = z.infer<typeof C.PossibleCause>
export type AiReading = z.infer<typeof C.AiReading>
export type AiIdentity = z.infer<typeof C.AiIdentity>
export type PossibleCheckState = z.infer<typeof C.PossibleCheckState>
export type PossibleCheckRun = z.infer<typeof C.PossibleCheckRun>
export type AnsweredQuestion = z.infer<typeof C.AnsweredQuestion>
export type AnsweredList = z.infer<typeof C.AnsweredList>
export type HandledRow = z.infer<typeof C.HandledRow>
export type HandledList = z.infer<typeof C.HandledList>
export type FindingEvent = z.infer<typeof C.FindingEvent>
/** A finding as every place shows it. */
export type View = z.infer<typeof C.View>
/** What External exposure states of a public target's finding (View.public, PublicReviewRow.public). */
export type PublicFacts = z.infer<typeof C.PublicFacts>
export type PublicReviewRow = z.infer<typeof C.PublicReviewRow>
export type PublicReview = z.infer<typeof C.PublicReview>
export type FirstItem = z.infer<typeof C.FirstItem>
/** Home at a glance. */
export type Overview = z.infer<typeof C.Overview>
export type Coverage = z.infer<typeof C.Coverage>
export type NotCompared = z.infer<typeof C.NotCompared>
