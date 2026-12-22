package browser

import (
	"bufio"
	"io"
)

type bufioReader = bufio.Reader

func newBufioReader(r io.Reader) *bufio.Reader { return bufio.NewReader(r) }
