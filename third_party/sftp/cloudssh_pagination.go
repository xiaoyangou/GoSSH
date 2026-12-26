// CloudSSH local extension: bounded SFTP directory enumeration.
// Original parsing code: github.com/pkg/sftp, BSD-2-Clause; see LICENSE.
package sftp

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
)

func (c *Client) ReadDirPage(ctx context.Context, p string, offset, limit int) ([]os.FileInfo, bool, error) {
	handle, err := c.opendir(ctx, p)
	if err != nil {
		return nil, false, err
	}
	defer c.close(handle) // this has to defer earlier than the lock below
	if offset < 0 || limit < 1 || limit > 2000 {
		return nil, false, fmt.Errorf("invalid directory pagination")
	}
	var seen int
	entries := make([]os.FileInfo, 0, limit)
	var done = false
	for !done {
		id := c.nextID()
		typ, data, err1 := c.sendPacket(ctx, nil, &sshFxpReaddirPacket{
			ID:     id,
			Handle: handle,
		})
		if err1 != nil {
			err = err1
			done = true
			break
		}
		switch typ {
		case sshFxpName:
			data, err = unmarshalSID(id, data)
			if err != nil {
				return nil, false, err
			}
			var count int
			count, data, err = unmarshalCount(data)
			if err != nil {
				return nil, false, err
			}
			for range count {
				var filename string
				filename, data, err = unmarshalStringSafe(data)
				if err != nil {
					return nil, false, err
				}
				_, data, err = unmarshalStringSafe(data) // discard longname
				if err != nil {
					return nil, false, err
				}
				var attr *FileStat
				attr, data, err = unmarshalAttrs(data)
				if err != nil {
					return nil, false, err
				}
				if filename == "." || filename == ".." {
					continue
				}
				if seen >= offset {
					if len(entries) >= limit {
						return entries, true, nil
					}
					entries = append(entries, fileInfoFromStat(attr, path.Base(filename)))
				}
				seen++
			}
		case sshFxpStatus:
			// TODO(dfc) scope warning!
			err = normaliseError(unmarshalStatus(id, data))
			done = true
		default:
			return nil, false, unimplementedPacketErr(typ)
		}
	}
	if err == io.EOF {
		err = nil
	}
	return entries, false, err
}
