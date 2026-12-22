// Only a definitive rejection of client evidence should consume an enrollment
// challenge. All other errors propagate to the Worker's 503 handler.
export class InvalidProof extends Error {}

// The evidence is authentic, but the current build policy excludes this client.
export class BuildNotAllowed extends InvalidProof {}
