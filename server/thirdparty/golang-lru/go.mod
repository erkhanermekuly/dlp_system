// A small least-recently-used cache written for University DLP. It stands in for github.com/hashicorp/golang-lru/v2
// (Mozilla Public License 2.0), which the 7z reader github.com/bodgit/sevenzip uses to keep a few derived AES keys:
// only components under permissive licenses go into the delivery (ТЗ 2.1, LC-01). It offers just what that reader calls.
module github.com/hashicorp/golang-lru/v2

go 1.22
