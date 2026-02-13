use domain::value_objects::Timestamp;

pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}
