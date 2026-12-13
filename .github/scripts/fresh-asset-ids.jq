# The manifest has content hashes. Its replayed draft verification also
# identifies the original GitHub objects, even for a byte-identical reupload.
def identities: map({id,name}) | sort_by(.name);
$boundary[0].draft_verification_facts.observations as $original |
($original | length) == 1 and .id == $original[0].release_id and
(.assets | length) == 4 and (.assets | unique_by(.id) | length) == 4 and
(.assets | identities) == ($original[0].assets | identities)
