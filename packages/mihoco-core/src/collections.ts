export type CollectionInput<T> = readonly (T | CollectionInput<T>)[]

function isCollection<T>(item: T | CollectionInput<T>): item is CollectionInput<T> {
  return Array.isArray(item)
}

export function collect<T>(items: CollectionInput<T>): T[] {
  const result: T[] = []
  function add(items: CollectionInput<T>) {
    for (const item of items) {
      if (isCollection<T>(item)) add(item)
      else result.push(item)
    }
  }
  add(items)
  return result
}
