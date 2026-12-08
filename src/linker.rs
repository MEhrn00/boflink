use crate::logging;

pub fn check_errored() {
    if logging::logger().has_error() {
        std::process::exit(1)
    }
}
