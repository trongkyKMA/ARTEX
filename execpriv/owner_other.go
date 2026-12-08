//go:build !unix

package execpriv

func owner(string) (int, int, bool) { return 0, 0, false }
