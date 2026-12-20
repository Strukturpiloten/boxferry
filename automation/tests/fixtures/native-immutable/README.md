# Native retry fixtures

`ci-native.yml.txt` and `prepare.yml.txt` are the staged native caller and read-only
preparation templates. Tests bind those exact templates to the synthetic admitted reader and
use the checkout's other reviewed workflows to make the complete 32-workflow catalog.

`job-names-803.txt` projects only the 32 rendered names, in provider order, from the complete
protected CI attempt 50562365026/1 on signed #803. Tests synthesize job and Check metadata.

`state-1769.json.txt` preserves the exact `eligibility-state.json` member from the BoxFerry
scheduled attempt 50590256585/1, artifact 17351736320. The authenticated archive SHA-256 is
`09aa52a763515de4cf3d996e2e4f83c47c844f43746d7aea893ad5f581ad3b32` and its member SHA-256 is
`7b6f78d46f4867ac19ba71e6b53f38b80759fff5d6360291d982f3e536312be6`.
The member is an observation-only checkpoint. Test policies and provider responses are modeled
locally and carry no live approval or dispatch authority.
