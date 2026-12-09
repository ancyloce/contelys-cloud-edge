package application

// ApplyRequest is what edge apply puts into place: the files that edge render wrote into From, a
// candidate directory, go into Out, the directory that the instances mount. A run of Edge's role
// that starts an instance again applies them only after the instance left service, so that it
// never loads, while it still serves, what was rendered for the instance that replaces it
// (section 08, ticket 33). The sink's procedure of section 03 is all that applying does, so the
// command hands the request to infrastructure.Files.Apply, with no use case between them.
type ApplyRequest struct {
	From string
	Out  string
}
