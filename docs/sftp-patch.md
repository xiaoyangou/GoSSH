# Bounded directory listing

Local source copy of github.com/pkg/sftp v1.13.13, with the addition of `cloudssh_pagination.go`. The source distribution omits upstream test files, including a static SSH test key. `ReadDirPage` limits retained directory entries to the requested page plus one server response packet. It reopens and skips entries for later pages; concurrent remote directory changes can reorder pages. No complete directory slice is built. Upstream BSD license retained. Original ReadDir remains available to dependency users.
