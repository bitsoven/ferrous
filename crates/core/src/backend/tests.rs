use super::*;
use crate::error::Error;

#[test]
fn error_mapping_is_explicit() {
    assert!(matches!(api(Error::NotFound), ApiError::NotFound));
    assert!(matches!(
        api(Error::Conflict("dup".into())),
        ApiError::Conflict(_)
    ));
    assert!(matches!(
        api(Error::Config("bad".into())),
        ApiError::Invalid(_)
    ));
    assert!(matches!(
        api(Error::State("db".into())),
        ApiError::Unavailable(_)
    ));
}
