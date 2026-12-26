//! A DNS server on localhost. The solver's unit tests use it too.

use hickory_resolver::proto::{
    op::{Message, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{CNAME, SOA},
    },
};
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// Answers each query with what `answer` makes of it.
pub async fn serve(
    answer: impl Fn(&Message) -> Result<Vec<Record>, ResponseCode> + Send + 'static,
) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buffer = [0; 512];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let query = Message::from_vec(&buffer[..length]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            match answer(&query) {
                Ok(records) => response.answers = records,
                Err(code) => response.metadata.response_code = code,
            }
            response.queries = query.queries;
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });

    address
}

/// Has `zones`, the CNAMEs that `cname` gives for a name, and nothing else.
pub async fn names(
    zones: &'static [&'static str],
    cname: impl Fn(&str) -> Option<String> + Send + 'static,
) -> SocketAddr {
    serve(move |query| {
        let query = &query.queries[0];
        let mut name = query.name().clone();
        let mut answers = Vec::new();

        if let Some(target) = cname(&name.to_ascii()) {
            let target = Name::from_ascii(target).unwrap();
            let cname = RData::CNAME(CNAME(target.clone()));
            answers.push(Record::from_rdata(name, 60, cname));
            name = target;
        }
        // Of the CNAME's target, if there is one, as a resolver answers.
        let is_zone = zones.contains(&name.to_ascii().trim_end_matches('.'));
        if is_zone && query.query_type() == RecordType::SOA {
            let soa = SOA::new(Name::root(), Name::root(), 1, 0, 0, 0, 0);
            answers.push(Record::from_rdata(name, 60, RData::SOA(soa)));
        }

        Ok(answers)
    })
    .await
}
