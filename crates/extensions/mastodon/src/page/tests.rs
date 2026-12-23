use super::LinkHeader;

#[test]
fn next_uses_question_mark_for_a_plain_path() {
    let header = LinkHeader::next("/api/v1/timelines/home", "42", 20);

    assert_eq!(
        header.as_str(),
        "</api/v1/timelines/home?max_id=42&limit=20>; rel=\"next\""
    );
}

#[test]
fn next_appends_to_a_path_that_already_has_a_query() {
    let header = LinkHeader::next("/api/v1/timelines/public?local=true", "42", 20);

    assert_eq!(
        header.as_str(),
        "</api/v1/timelines/public?local=true&max_id=42&limit=20>; rel=\"next\""
    );
}

#[test]
fn next_percent_encodes_link_and_header_delimiters_in_max_id() {
    let header = LinkHeader::next("/api/v1/timelines/home", "a&b>c;d\r\ne", 40);

    assert_eq!(
        header.as_str(),
        "</api/v1/timelines/home?max_id=a%26b%3Ec%3Bd%0D%0Ae&limit=40>; rel=\"next\""
    );
}

#[test]
fn next_keeps_unreserved_max_id_characters_readable() {
    let header = LinkHeader::next("/api/v1/timelines/home", "abc-123_.~", 40);

    assert_eq!(
        header.as_str(),
        "</api/v1/timelines/home?max_id=abc-123_.~&limit=40>; rel=\"next\""
    );
}
