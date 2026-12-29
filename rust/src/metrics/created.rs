//! The prometheus crate uses a schema predating created_timestamp. Preserve
//! these fields for Prometheus clients tracking resets across restarts.
use prometheus::{
    core::{Collector, Desc},
    proto::{self, MetricFamily},
};
use protobuf::{
    Message,
    descriptor::{
        FieldDescriptorProto,
        field_descriptor_proto::{Label, Type},
    },
    reflect::{FileDescriptor, MessageDescriptor},
    well_known_types::timestamp,
};
use std::{
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};

const COUNTER: u32 = 3;
const HISTOGRAM: u32 = 15;

pub(super) struct Created<T> {
    inner: T,
    time: Vec<u8>,
}

impl<T> Created<T> {
    pub(super) fn new(inner: T) -> anyhow::Result<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let time = timestamp::Timestamp {
            seconds: now.as_secs() as i64,
            nanos: now.subsec_nanos() as i32,
            ..Default::default()
        }
        .write_to_bytes()?;
        Ok(Self { inner, time })
    }
}

impl<T: Collector> Collector for Created<T> {
    fn desc(&self) -> Vec<&Desc> {
        self.inner.desc()
    }
    fn collect(&self) -> Vec<MetricFamily> {
        let mut families = self.inner.collect();
        for metric in families.iter_mut().flat_map(|family| &mut family.metric) {
            if let Some(counter) = metric.counter.as_mut() {
                counter
                    .mut_unknown_fields()
                    .add_length_delimited(COUNTER, self.time.clone());
            }
            if let Some(histogram) = metric.histogram.as_mut() {
                histogram
                    .mut_unknown_fields()
                    .add_length_delimited(HISTOGRAM, self.time.clone());
            }
        }
        families
    }
}

// Binary encoding preserves unknown fields directly. For protobuf text only,
// give the printer the two extra field names from client_model/metrics.proto.
static FAMILY: LazyLock<MessageDescriptor> = LazyLock::new(|| {
    let mut file = proto::file_descriptor().proto().clone();
    let dep = timestamp::file_descriptor();
    file.dependency.push(dep.name().to_owned());
    for message in &mut file.message_type {
        let number = match message.name() {
            "Counter" => COUNTER,
            "Histogram" => HISTOGRAM,
            _ => continue,
        };
        let mut field = FieldDescriptorProto::new();
        field.set_name("created_timestamp".into());
        field.set_number(number as i32);
        field.set_type(Type::TYPE_MESSAGE);
        field.set_type_name(".google.protobuf.Timestamp".into());
        field.set_label(Label::LABEL_OPTIONAL);
        message.field.push(field);
    }
    FileDescriptor::new_dynamic(file, std::slice::from_ref(dep))
        .expect("valid Prometheus timestamp schema")
        .message_by_package_relative_name("MetricFamily")
        .expect("Prometheus MetricFamily")
});

pub(super) fn print(family: &MetricFamily, pretty: bool) -> protobuf::Result<String> {
    let msg = FAMILY.parse_from_bytes(&family.write_to_bytes()?)?;
    Ok(if pretty {
        protobuf::text_format::print_to_string_pretty(&*msg)
    } else {
        protobuf::text_format::print_to_string(&*msg)
    })
}
