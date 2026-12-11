package cli

import (
	"os"

	"github.com/atotto/clipboard"
	"github.com/aymanbagabas/go-osc52/v2"
)

// copyToClipboard writes text to the operator's clipboard. It first tries the
// native clipboard helper (xclip/xsel/pbcopy/wl-copy depending on the platform)
// and falls back to the OSC 52 terminal sequence, which also works through SSH
// and tmux when the terminal supports it.
func copyToClipboard(text string) error {
	if err := clipboard.WriteAll(text); err == nil {
		return nil
	}
	if _, err := osc52.New(text).WriteTo(os.Stderr); err != nil {
		return err
	}
	return nil
}
