// The event types the playground's sample Transmitter offers, the sample Receiver can request, and the
// validator recognises: every CAEP, RISC and SCIM type in the catalogue, plus the WISE draft profile's
// workload events. SSF's own events are always sendable and are not listed here.
//
// WISE is a draft (see prospective.ts): its events are enabled so implementers can try them end to end,
// and they change whenever the draft does. IITP and MLE stay on /events/ only.

import { EVENTS, uri, type EventType } from './events';
import { PROSPECTIVE_PROFILES, WISE_EVENTS } from './prospective';

export const PLAYGROUND_EVENTS: EventType[] = [...EVENTS.filter((e) => e.spec !== 'ssf'), ...WISE_EVENTS];

export const WISE_DRAFT = PROSPECTIVE_PROFILES.find((p) => p.id === 'wise')!.draft;

/** True for event types that come from a draft profile rather than a final specification. */
export const isDraft = (e: EventType) => e.spec === 'wise';

export { uri };
