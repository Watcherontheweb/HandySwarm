package backup

import (
	"errors"
	"strings"
	"testing"
)

func TestG6BackupTarget_DirAbsoluteAccepted(t *testing.T) {
	got, err := ParseTarget("dir:/srv/backup")
	if err != nil {
		t.Fatalf("ParseTarget: %v", err)
	}
	if got.Kind != KindDir {
		t.Fatalf("Kind = %q, want %q", got.Kind, KindDir)
	}
	if got.Location != "/srv/backup" {
		t.Fatalf("Location = %q, want %q", got.Location, "/srv/backup")
	}
	if got.AppendOnly {
		t.Fatal("AppendOnly = true, want false: parsing never turns it on")
	}
}

func TestG6BackupTarget_DirNestedAccepted(t *testing.T) {
	got, err := ParseTarget("dir:/srv/backup/household-1")
	if err != nil {
		t.Fatalf("ParseTarget: %v", err)
	}
	if got.Kind != KindDir || got.Location != "/srv/backup/household-1" {
		t.Fatalf("got %+v", got)
	}
}

func TestG6BackupTarget_S3Accepted(t *testing.T) {
	got, err := ParseTarget("s3://bucket-1/household-1")
	if err != nil {
		t.Fatalf("ParseTarget: %v", err)
	}
	if got.Kind != KindS3 {
		t.Fatalf("Kind = %q, want %q", got.Kind, KindS3)
	}
	if got.Location != "bucket-1/household-1" {
		t.Fatalf("Location = %q, want %q", got.Location, "bucket-1/household-1")
	}
	if got.AppendOnly {
		t.Fatal("AppendOnly = true, want false")
	}
}

func TestG6BackupTarget_S3BucketOnlyAccepted(t *testing.T) {
	got, err := ParseTarget("s3://bucket-1")
	if err != nil {
		t.Fatalf("ParseTarget: %v", err)
	}
	if got.Kind != KindS3 || got.Location != "bucket-1" {
		t.Fatalf("got %+v", got)
	}
}

func TestG6BackupTarget_EmptyRefused(t *testing.T) {
	for _, s := range []string{"", "   "} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrEmpty) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrEmpty", s, err)
		}
	}
}

func TestG6BackupTarget_DirEmptyLocationRefused(t *testing.T) {
	_, err := ParseTarget("dir:")
	if !errors.Is(err, ErrEmpty) {
		t.Fatalf("error = %v, want ErrEmpty", err)
	}
}

func TestG6BackupTarget_RelativePathRefused(t *testing.T) {
	for _, s := range []string{"dir:backups", "dir:./backups", "dir:backups/household-1"} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrRelative) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrRelative", s, err)
		}
	}
}

func TestG6BackupTarget_DotDotRefused(t *testing.T) {
	for _, s := range []string{"dir:/srv/../etc", "dir:/srv/backup/..", "s3://bucket-1/a/../b"} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrUnclean) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrUnclean", s, err)
		}
	}
}

func TestG6BackupTarget_UncleanPathRefused(t *testing.T) {
	for _, s := range []string{"dir:/srv//backup", "dir:/srv/backup/", "s3://bucket-1/a//b"} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrUnclean) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrUnclean", s, err)
		}
	}
}

func TestG6BackupTarget_OtherSchemeRefused(t *testing.T) {
	for _, s := range []string{"file:/srv/backup", "ftp://bucket-1/x", "http://bucket-1/x", "sftp:/srv/backup", "nfs:/srv/backup"} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrScheme) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrScheme", s, err)
		}
	}
}

func TestG6BackupTarget_NoSchemeRefused(t *testing.T) {
	for _, s := range []string{"backups", "/srv/backup", "bucket-1/prefix"} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrScheme) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrScheme", s, err)
		}
	}
}

func TestG6BackupTarget_SchemeCaseRefused(t *testing.T) {
	for _, s := range []string{"DIR:/srv/backup", "S3://bucket-1/x", "Dir:/srv/backup"} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrScheme) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrScheme", s, err)
		}
	}
}

func TestG6BackupTarget_UserInfoRefused(t *testing.T) {
	for _, s := range []string{
		"s3://user:pass-word@bucket-1/prefix",
		"dir://user:pass-word@/srv/backup",
		"dir:/srv/back@ups",
	} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrCredentials) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrCredentials", s, err)
		}
	}
}

func TestG6BackupTarget_QueryStringRefused(t *testing.T) {
	for _, s := range []string{
		"dir:/srv/backup?token=pass-word",
		"s3://bucket-1/prefix?x-amz-credential=pass-word",
		"s3://bucket-1/prefix?",
	} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrCredentials) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrCredentials", s, err)
		}
	}
}

func TestG6BackupTarget_S3FormRefused(t *testing.T) {
	for _, s := range []string{"s3:bucket-1/prefix", "s3:/bucket-1/prefix"} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrS3Form) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrS3Form", s, err)
		}
	}
}

func TestG6BackupTarget_S3EmptyBucketRefused(t *testing.T) {
	for _, s := range []string{"s3://", "s3:///prefix"} {
		_, err := ParseTarget(s)
		if !errors.Is(err, ErrBucket) {
			t.Fatalf("ParseTarget(%q) error = %v, want ErrBucket", s, err)
		}
	}
}

func TestG6BackupTarget_ErrorNeverEchoesTheTarget(t *testing.T) {
	const secret = "pass-word-not-a-real-credential"
	for _, s := range []string{
		"s3://user:" + secret + "@bucket-1/prefix",
		"dir:/srv/backup?token=" + secret,
		"dir:/srv/backup?password=" + secret,
		"ftp://user:" + secret + "@bucket-1/x",
	} {
		_, err := ParseTarget(s)
		if err == nil {
			t.Fatalf("ParseTarget(%q) was accepted", s)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error echoes the credential: %v", err)
		}
	}
}

func TestG6BackupTarget_WarningNoTarget(t *testing.T) {
	want := "No off-host backup is set. If this computer is lost, history not on another device is lost too."
	if got := Warning(nil); got != want {
		t.Fatalf("Warning(nil) = %q, want %q", got, want)
	}
	if got := Warning(&Target{}); got != want {
		t.Fatalf("Warning(empty) = %q, want %q", got, want)
	}
	if got := Warning(&Target{Kind: KindDir}); got != want {
		t.Fatalf("Warning(kind only) = %q, want %q", got, want)
	}
}

func TestG6BackupTarget_WarningNotAppendOnly(t *testing.T) {
	want := "This backup target can be changed or deleted by anything that can reach it, so choose a target that only lets new backups be added."
	if NotAppendOnlyWarning != want {
		t.Fatalf("NotAppendOnlyWarning = %q, want %q", NotAppendOnlyWarning, want)
	}
	for _, tgt := range []Target{
		{Kind: KindDir, Location: "/srv/backup"},
		{Kind: KindS3, Location: "bucket-1/prefix"},
	} {
		got := Warning(&tgt)
		if got != want {
			t.Fatalf("Warning(%+v) = %q, want %q", tgt, got, want)
		}
		if got == NoTargetWarning {
			t.Fatal("a set target must not show the no-target warning")
		}
	}
}

func TestG6BackupTarget_WarningAppendOnlySilent(t *testing.T) {
	for _, tgt := range []Target{
		{Kind: KindDir, Location: "/srv/backup", AppendOnly: true},
		{Kind: KindS3, Location: "bucket-1/prefix", AppendOnly: true},
	} {
		if got := Warning(&tgt); got != "" {
			t.Fatalf("Warning(%+v) = %q, want empty", tgt, got)
		}
	}
}

func TestG6BackupTarget_WarningNeverNamesTheTarget(t *testing.T) {
	tgt := Target{Kind: KindDir, Location: "/srv/backup/household-1"}
	for _, got := range []string{Warning(&tgt), Warning(nil), Warning(&Target{Kind: KindS3, Location: "bucket-1/x"})} {
		if strings.Contains(got, "/srv") || strings.Contains(got, "bucket-1") {
			t.Fatalf("warning names the target: %q", got)
		}
	}
}
