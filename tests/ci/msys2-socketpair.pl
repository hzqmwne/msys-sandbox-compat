use strict;
use warnings;
use Socket qw(AF_UNIX SOCK_STREAM);
$| = 1;
print "perl=$^V platform=$^O family=AF_UNIX(", AF_UNIX, ")\n";
socketpair(my $left, my $right, AF_UNIX, SOCK_STREAM, 0)
    or die "socketpair errno=" . (0 + $!) . " $!\n";
syswrite($left, "x", 1) == 1 or die "send errno=" . (0 + $!) . " $!\n";
sysread($right, my $value, 1) == 1 or die "recv errno=" . (0 + $!) . " $!\n";
die "unexpected payload\n" unless $value eq "x";
print "PROBE-PASS\n";
