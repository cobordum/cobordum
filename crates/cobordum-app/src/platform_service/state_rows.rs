//! Maintenance can change a row's state while scanning. Resume after the
//! previous page's last key, even if all rows in that page are now gone.
use cobordum_domain::error::DomainResult;
use cobordum_ports::storage::{ResourceCursor, ResourceStorePort, StoredResource};

pub(super) struct StateRows<'a> {
    store: &'a dyn ResourceStorePort,
    kind: &'a str,
    state: &'a str,
    after: Option<ResourceCursor>,
    pending: std::vec::IntoIter<StoredResource>,
    done: bool,
}

impl<'a> StateRows<'a> {
    pub(super) fn new(store: &'a dyn ResourceStorePort, kind: &'a str, state: &'a str) -> Self {
        Self {
            store,
            kind,
            state,
            after: None,
            pending: Vec::new().into_iter(),
            done: false,
        }
    }

    pub(super) async fn next(&mut self) -> DomainResult<Option<StoredResource>> {
        const PAGE_SIZE: usize = 200;
        if self.pending.len() == 0 && !self.done {
            let page = self
                .store
                .list_by_state_after(self.kind, self.state, self.after.take(), PAGE_SIZE)
                .await?;
            self.after = page.last().map(|r| (r.created_at, r.id.clone()));
            self.done = page.len() < PAGE_SIZE;
            self.pending = page.into_iter();
        }
        Ok(self.pending.next())
    }
}
